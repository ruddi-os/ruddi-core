//! Updates of the whole system (plan section 4.3): find a release, write it
//! into the other slot, start it once on trial, and keep it only if it works.
//!
//! One thread does all the work, step by step, so two installs can never run
//! at the same time. Everybody else only reads its state or hands it a job.
//!
//! What makes it safe is not this code but the boot chain: a trial start
//! lasts for one boot. Whatever goes wrong on the new release (a crash, a
//! hang, a power cut, sysd itself broken), the next start is the old release
//! again. Only [`Worker::commit`], after a minute of passed checks, changes
//! that.

pub mod health;
pub mod rauc;
pub mod record;
pub mod schedule;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ruddi_common::config::Source;
use ruddi_common::diag::{DiagId, Severity};
use ruddi_common::sysreq::{
    AvailableRelease, LastCheck, SlotInfo, UpdateOutcome, UpdatePhase, UpdateRecord,
    UpdateStatusReport,
};
use ruddi_common::updateconfig::{UpdateConfig, UpdateMode, is_update_url};
use ruddi_common::updatemanifest::{self as manifest, Release};
use ruddi_common::{fsutil, paths, unix_now};

use crate::collect::SysRoot;
use crate::exec;
use crate::state::State;
use rauc::Rauc;
use record::{Offer, Pending, Record, Resume, Stage};

pub const FETCH_UNIT: &str = "ruddi-update-fetch.service";
const FETCH_CONF: &str = "/run/ruddi/update-fetch.conf";
const FETCH_DIR: &str = "/run/ruddi-update";
const API_UNIT_FILE: &str = "/usr/lib/systemd/system/ruddi-apid.service";
const DHCPD_UNIT: &str = "ruddi-dhcpd.service";
const DHCPD_CONFIG: &str = "/run/ruddi/dhcpd.toml";
/// Written by the image's tryboot backend while a slot is armed.
const ARMED_FILE: &str = "/run/ruddi/tryboot-pending";
/// The firmware reads this reboot argument: partition 0 (let `autoboot.txt`
/// choose), one start with the `[tryboot]` section.
const TRYBOOT: &str = "0 tryboot";

/// Pause between two tries within one night.
const RETRY: Duration = Duration::from_secs(1800);
/// The catch-up check after a start, for devices that are off at night.
const CATCH_UP_AFTER_SECS: u64 = 15 * 60;
const DAY: u64 = 86_400;
/// An offered release that is still not installed after this long is shown.
const WAITING_SECS: u64 = 3 * DAY;
/// Failed checks are shown when none has worked for this long.
const NO_CHECK_SECS: u64 = 7 * DAY;

/// Diagnostics that come from here.
pub const DIAGNOSTICS: [DiagId; 3] = [
    DiagId::UpdateRolledBack,
    DiagId::UpdateFailed,
    DiagId::UpdateAvailable,
];

/// Limits and addresses of the health check; tests shorten them.
#[derive(Debug, Clone)]
pub struct Policy {
    /// How often the updater looks at the clock.
    pub tick: Duration,
    /// Pause between two rounds of checks.
    pub poll: Duration,
    /// All checks must pass for this long.
    pub stable: Duration,
    /// Seconds after the start of the device at which a trial has failed.
    pub deadline_secs: u64,
    pub dns: SocketAddr,
    pub http: SocketAddr,
    /// Only ask the update server when NTP has set the clock.
    pub need_synced_clock: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            tick: Duration::from_secs(30),
            poll: Duration::from_secs(5),
            stable: Duration::from_secs(60),
            deadline_secs: 12 * 60,
            dns: (Ipv4Addr::LOCALHOST, 53).into(),
            http: (Ipv4Addr::LOCALHOST, 80).into(),
            need_synced_clock: true,
        }
    }
}

/// Work handed to the updater thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Job {
    Check,
    Install {
        /// A local bundle instead of the channel's release.
        bundle: Option<String>,
        allow_downgrade: bool,
    },
    GoBack,
}

/// Facts about the running image from `/usr/lib/ruddi/build.conf`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Image {
    pub version: Option<String>,
    pub update_url: Option<String>,
}

impl Image {
    pub fn read(root: &SysRoot) -> Self {
        root.read(paths::BUILD_CONF)
            .map(|t| Self::parse(&t))
            .unwrap_or_default()
    }

    fn parse(text: &str) -> Self {
        let get = |key: &str| {
            text.lines()
                .filter_map(|l| l.trim().split_once('='))
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.trim_matches(['"', '\'']).to_owned())
                .filter(|v| !v.is_empty())
        };
        Self {
            version: get("RUDDI_VERSION"),
            // It goes into a file for curl, so it is checked like the setting.
            update_url: get("RUDDI_UPDATE_URL").filter(|u| is_update_url(u)),
        }
    }
}

#[derive(Debug, Default)]
struct Shared {
    record: Record,
    phase: UpdatePhase,
    percent: Option<u8>,
    message: Option<String>,
    /// Last known slot state; asking RAUC mounts a partition, so a status
    /// request never does.
    slots: Option<rauc::Status>,
    next_run: Option<u64>,
    /// A job is waiting for the thread.
    queued: bool,
}

#[derive(Debug)]
pub struct Updater {
    shared: Mutex<Shared>,
    tx: Sender<Job>,
    rx: Mutex<Option<Receiver<Job>>>,
    image: Image,
    has_keys: bool,
    record_file: PathBuf,
}

/// Why a job was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Busy(UpdatePhase),
    /// The thread is not running (a system without slots).
    Unavailable,
}

impl Refused {
    pub fn message(self) -> &'static str {
        match self {
            Refused::Busy(UpdatePhase::Verifying) => {
                "a new release is being checked; try again in a few minutes"
            }
            Refused::Busy(_) => "an update is already running",
            Refused::Unavailable => "this system cannot be updated here: it has no system slots",
        }
    }
}

impl Updater {
    pub fn new(record_file: PathBuf, root: &SysRoot) -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            shared: Mutex::new(Shared {
                record: Record::load(&record_file),
                ..Shared::default()
            }),
            tx,
            rx: Mutex::new(Some(rx)),
            image: Image::read(root),
            has_keys: !read_keys(root).is_empty(),
            record_file,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The version of the running image.
    pub fn version(&self) -> &str {
        self.image
            .version
            .as_deref()
            .unwrap_or(ruddi_common::VERSION)
    }

    fn url<'a>(&'a self, cfg: &'a UpdateConfig) -> Option<&'a str> {
        let url = if cfg.url.is_empty() {
            self.image.update_url.as_deref()
        } else {
            Some(cfg.url.as_str())
        };
        url.map(|u| u.trim_end_matches('/'))
    }

    fn configured(&self, cfg: &UpdateConfig) -> bool {
        self.has_keys && self.url(cfg).is_some()
    }

    pub fn phase(&self) -> UpdatePhase {
        self.lock().phase
    }

    /// Hands a job to the thread. Its progress shows in the status.
    pub fn request(&self, job: Job) -> Result<(), Refused> {
        let mut s = self.lock();
        let busy = !matches!(s.phase, UpdatePhase::Idle | UpdatePhase::Ready);
        if busy || s.queued {
            return Err(Refused::Busy(s.phase));
        }
        if s.slots.is_none() && job != Job::Check {
            return Err(Refused::Unavailable);
        }
        self.tx.send(job).map_err(|_| Refused::Unavailable)?;
        s.queued = true;
        s.message = None;
        Ok(())
    }

    /// Hides the notice about a failed update.
    pub fn dismiss(&self) -> std::io::Result<()> {
        let mut s = self.lock();
        if s.record.notice.take().is_some() {
            s.record.save(&self.record_file)?;
        }
        Ok(())
    }

    /// The offered release, if it belongs to the chosen channel and is newer
    /// than the running one.
    fn offered<'a>(&self, s: &'a Shared, cfg: &UpdateConfig) -> Option<&'a Offer> {
        let running = self.running(s);
        s.record
            .offer
            .as_ref()
            .filter(|o| o.channel == cfg.channel.as_str())
            .filter(|o| {
                let offered = (o.release.version.as_str(), o.release.build.as_deref());
                manifest::is_newer(offered, (self.version(), running)) == Some(true)
            })
    }

    /// Build of the running slot, when RAUC wrote it.
    fn running<'a>(&self, s: &'a Shared) -> Option<&'a str> {
        s.slots
            .as_ref()
            .and_then(rauc::Status::current)
            .filter(|c| c.version.as_deref() == Some(self.version()))
            .and_then(|c| c.build.as_deref())
    }

    pub fn report(&self, cfg: &UpdateConfig) -> UpdateStatusReport {
        let s = self.lock();
        let current = s.slots.as_ref().and_then(rauc::Status::current);
        let other = s.slots.as_ref().and_then(rauc::Status::other);
        let resting = matches!(s.phase, UpdatePhase::Idle | UpdatePhase::Ready);
        UpdateStatusReport {
            // Whoever asked for a job can follow it from the first moment.
            phase: if s.queued && resting {
                UpdatePhase::Checking
            } else {
                s.phase
            },
            percent: s.percent,
            message: s.message.clone(),
            mode: cfg.mode,
            channel: cfg.channel,
            configured: self.configured(cfg),
            current: SlotInfo {
                slot: current.map(|c| c.bootname.clone()).unwrap_or_default(),
                version: Some(self.version().to_owned()),
                build: self.running(&s).map(str::to_owned),
                bootable: true,
            },
            other: other.map(|o| SlotInfo {
                slot: o.bootname.clone(),
                version: o.version.clone(),
                build: o.build.clone(),
                bootable: o.bootable,
            }),
            available: self.offered(&s, cfg).map(|o| {
                let r = &o.release;
                AvailableRelease {
                    version: r.version.clone(),
                    build: r.build.clone(),
                    security: r.security,
                    summary: r.summary.clone(),
                    notes_url: r.notes.clone(),
                    size_bytes: r.size,
                    failed_before: s.record.is_blocked(&r.version, r.build.as_deref()),
                }
            }),
            last_check: s.record.last_check.clone(),
            next_check_at: s.next_run,
            history: s.record.history.clone(),
        }
    }

    /// The updater's part of the diagnostics.
    pub fn diagnostics(&self, cfg: &UpdateConfig, now: u64) -> Vec<(DiagId, Severity, String)> {
        let s = self.lock();
        let mut out = Vec::new();
        if let Some(n) = &s.record.notice {
            let why = n.reason.as_deref().unwrap_or("unknown reason");
            out.push(if n.outcome == UpdateOutcome::RolledBack {
                (
                    DiagId::UpdateRolledBack,
                    Severity::Warning,
                    format!(
                        "Release {} did not work on this device ({why}), so release {} is back in use.",
                        n.version, n.from_version
                    ),
                )
            } else {
                (
                    DiagId::UpdateFailed,
                    Severity::Warning,
                    format!("Release {} could not be installed: {why}.", n.version),
                )
            });
        } else if cfg.mode != UpdateMode::Off
            && self.configured(cfg)
            && let Some(c) = s.record.last_check.as_ref().filter(|c| !c.ok)
            && let Some(since) = s.record.failing_since
            && now.saturating_sub(since) >= NO_CHECK_SECS
        {
            out.push((
                DiagId::UpdateFailed,
                Severity::Warning,
                format!(
                    "Checking for updates has not worked for {} days: {}.",
                    now.saturating_sub(since) / DAY,
                    c.message
                ),
            ));
        }
        if let Some(o) = self.offered(&s, cfg)
            && (cfg.mode != UpdateMode::Install || now.saturating_sub(o.seen_at) >= WAITING_SECS)
        {
            let severity = if o.release.security {
                Severity::Warning
            } else {
                Severity::Info
            };
            let what = if o.release.security {
                "security release"
            } else {
                "release"
            };
            out.push((
                DiagId::UpdateAvailable,
                severity,
                format!("A new {what} is available: {}.", o.release.version),
            ));
        }
        out
    }
}

fn read_keys(root: &SysRoot) -> Vec<minisign_verify::PublicKey> {
    let mut files: Vec<(String, String)> = std::fs::read_dir(root.path(paths::UPDATE_KEYS_DIR))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "pub"))
        .filter_map(|p| {
            let text = String::from_utf8(fsutil::read_limited(&p, 4096).ok()?).ok()?;
            Some((p.file_name()?.to_string_lossy().into_owned(), text))
        })
        .collect();
    files.sort();
    files
        .iter()
        .filter_map(|(file, text)| {
            manifest::parse_key(text)
                .inspect_err(|error| tracing::warn!(file, error, "unusable update key"))
                .ok()
        })
        .collect()
}

/// Starts the updater thread.
pub fn spawn(state: Arc<State>) {
    let rx = state
        .updates
        .rx
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    let Some(rx) = rx else { return };
    let spawned = std::thread::Builder::new()
        .name("updater".into())
        .spawn(move || Worker::new(state).run(&rx));
    if let Err(e) = spawned {
        tracing::error!(error = %e, "could not start the updater");
    }
}

struct Worker {
    state: Arc<State>,
    rauc: Rauc,
    /// The slots are known and a pending update was looked at.
    resumed: bool,
    last_try: Option<Instant>,
    caught_up: bool,
}

impl Worker {
    fn new(state: Arc<State>) -> Self {
        Self {
            rauc: Rauc::new(&state.settings.tools.rauc),
            state,
            resumed: false,
            last_try: None,
            caught_up: false,
        }
    }

    fn up(&self) -> &Updater {
        &self.state.updates
    }

    fn root(&self) -> &SysRoot {
        &self.state.settings.sysroot
    }

    fn policy(&self) -> &Policy {
        &self.state.settings.update_policy
    }

    fn set(&self, phase: UpdatePhase, message: Option<String>) {
        let mut s = self.up().lock();
        s.phase = phase;
        s.percent = (phase == UpdatePhase::Installing).then_some(0);
        s.message = message;
    }

    /// Changes the record and stores it.
    fn update_record(&self, f: impl FnOnce(&mut Record)) -> std::io::Result<()> {
        let mut s = self.up().lock();
        f(&mut s.record);
        s.record.save(&self.up().record_file)
    }

    fn note(&self, f: impl FnOnce(&mut Record)) {
        if let Err(e) = self.update_record(f) {
            tracing::error!(error = %e, "could not store the update record");
        }
    }

    fn pending(&self) -> Option<Pending> {
        self.up().lock().record.pending.clone()
    }

    fn run(mut self, rx: &Receiver<Job>) {
        loop {
            if !self.resumed {
                if !self.resume() {
                    return;
                }
                self.state.look_at_updates();
                if self.resumed {
                    self.plan(&self.state.update_config(), unix_now());
                }
            }
            let wait = if self.resumed {
                self.policy().tick
            } else {
                self.policy().poll
            };
            match rx.recv_timeout(wait) {
                Ok(job) => {
                    self.job(job);
                    self.up().lock().queued = false;
                    self.state.look_at_updates();
                }
                Err(RecvTimeoutError::Timeout) if self.resumed => self.tick(),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    // --- Start -----------------------------------------------------------

    /// Finds out where a pending update stands. False if this system has no
    /// slots at all (a development machine): then the thread ends.
    fn resume(&mut self) -> bool {
        let slots = match self.refresh() {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::info!("no RAUC on this system; updates are off");
                self.set(
                    UpdatePhase::Idle,
                    Some("This system has no system slots.".into()),
                );
                return false;
            }
            Err(e) => {
                // Asked again every few seconds: say it once.
                let text = format!("The system slots are not known: {e}.");
                if self.up().lock().message.as_ref() != Some(&text) {
                    tracing::warn!(error = %e, "slot state not known yet");
                    self.set(UpdatePhase::Idle, Some(text));
                }
                return true;
            }
        };
        self.resumed = true;
        let trial = slots.on_trial(self.armed());
        let pending = self.pending();
        match record::resume(
            pending.as_ref(),
            &slots.booted,
            trial,
            &self.state.boot_id(),
        ) {
            Resume::Idle => self.set(UpdatePhase::Idle, None),
            Resume::Verify => self.verify(&slots),
            Resume::Ready => self.ready(&slots),
            Resume::Committed => {
                tracing::info!("the last update was made the default");
                self.committed();
            }
            Resume::RolledBack(why) => self.rolled_back(why),
        }
        true
    }

    fn refresh(&self) -> std::io::Result<rauc::Status> {
        let slots = self.rauc.status()?;
        self.up().lock().slots = Some(slots.clone());
        Ok(slots)
    }

    fn armed(&self) -> bool {
        self.root()
            .read(ARMED_FILE)
            .is_some_and(|t| !t.trim().is_empty())
    }

    /// An installed release waits for its start. Checks that the other slot
    /// still holds it: someone may have used `rauc` by hand.
    fn ready(&self, slots: &rauc::Status) {
        let Some(p) = self.pending() else { return };
        let there = slots.other().is_some_and(|o| {
            o.bootable
                && o.bootname == p.to_slot
                && (p.going_back || o.version.as_deref() == Some(p.version.as_str()))
        });
        if there {
            // After a trial that ended early it waits like a fresh install,
            // but the tries it has had still count.
            if p.stage != Stage::Installed {
                self.note(|r| {
                    if let Some(p) = &mut r.pending {
                        p.stage = Stage::Installed;
                    }
                });
            }
            let text = waiting_text(&p.version, self.state.update_config().mode);
            self.set(UpdatePhase::Ready, Some(text));
        } else {
            tracing::warn!(
                version = p.version,
                "the installed release is gone from its slot"
            );
            self.note(|r| r.pending = None);
            self.set(UpdatePhase::Idle, None);
        }
    }

    // --- Trial -----------------------------------------------------------

    /// This boot is a trial. Ends with a commit or a restart.
    fn verify(&self, slots: &rauc::Status) {
        let pending = match self.pending().filter(|p| p.to_slot == slots.booted) {
            Some(p) => p,
            None => {
                // Started by hand, or the record was lost.
                let p = Pending {
                    version: self.up().version().to_owned(),
                    from_version: slots
                        .other()
                        .and_then(|o| o.version.clone())
                        .unwrap_or_else(|| "unknown".into()),
                    to_slot: slots.booted.clone(),
                    stage: Stage::Trial,
                    attempts: 1,
                    ..Pending::default()
                };
                self.note(|r| r.pending = Some(p.clone()));
                p
            }
        };
        tracing::info!(
            version = pending.version,
            slot = slots.booted,
            "running on trial"
        );
        self.set(
            UpdatePhase::Verifying,
            Some(format!("Checking that release {} works.", pending.version)),
        );
        let mut good_since: Option<Instant> = None;
        let mut last = String::new();
        loop {
            let report = self.health(&pending);
            let problem = if report.ok() {
                let since = *good_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= self.policy().stable {
                    match self.commit() {
                        Ok(()) => return,
                        Err(e) => format!("it could not be made the default: {e}"),
                    }
                } else {
                    String::new()
                }
            } else {
                good_since = None;
                report.text()
            };
            if problem != last {
                if problem.is_empty() {
                    tracing::info!("trial: all checks pass");
                } else {
                    tracing::warn!("trial: {problem}");
                }
                last = problem;
            }
            // A stable minute that has begun may finish; a failing check
            // resets it, so this ends.
            if good_since.is_none() && self.state.uptime() >= self.policy().deadline_secs
                || self.state.uptime()
                    >= self.policy().deadline_secs + 2 * self.policy().stable.as_secs()
            {
                self.give_up(if last.is_empty() {
                    "it was not stable".into()
                } else {
                    last
                });
                return;
            }
            std::thread::sleep(self.policy().poll);
        }
    }

    fn health(&self, p: &Pending) -> health::Report {
        let mut r = health::Report::default();
        r.add(health::data(&self.state.settings.paths.state_dir()));
        if p.had_config && self.state.config_source() != Source::Current {
            r.add(Err("it cannot read the settings".into()));
        }
        if unix_now() < self.state.floor() {
            r.add(Err("the clock is wrong".into()));
        }
        r.add(health::dns(self.policy().dns));
        if self.root().path(DHCPD_CONFIG).exists() && !self.state.unit_active(DHCPD_UNIT) {
            r.add(Err("the DHCP server is not running".into()));
        }
        if self.root().path(API_UNIT_FILE).exists() {
            r.add(health::http(self.policy().http));
        }
        if p.had_network && !health::has_network() {
            r.add(Err("it has no network connection".into()));
        }
        r
    }

    /// Makes the running slot the default, and checks that it really is.
    fn commit(&self) -> Result<(), String> {
        self.rauc.mark_good().map_err(|e| e.to_string())?;
        let slots = self.refresh().map_err(|e| e.to_string())?;
        if slots.on_trial(self.armed()) {
            return Err("the boot setting did not change".into());
        }
        self.committed();
        Ok(())
    }

    fn committed(&self) {
        let Some(p) = self.pending() else { return };
        tracing::info!(version = p.version, "release committed");
        self.note(|r| {
            r.unblock(&p.version, p.build.as_deref());
            if p.going_back {
                // Do not install the release that the user just left.
                r.block(&p.from_version, p.from_build.as_deref());
            }
            r.finish(entry(&p, UpdateOutcome::Committed, None));
        });
        self.set(UpdatePhase::Idle, None);
    }

    /// The release on trial does not work: back to the old one.
    fn give_up(&self, why: String) {
        tracing::error!("the release on trial does not work: {why}");
        self.note(|r| {
            if let Some(p) = &mut r.pending {
                p.failure = Some(why.clone());
            }
        });
        if let Err(e) = self.rauc.mark_bad() {
            tracing::warn!(error = %e, "could not mark this slot bad");
        }
        self.set(UpdatePhase::Rebooting, Some(format!("Going back: {why}.")));
        // A plain restart is enough: the default never changed.
        self.restart(None);
    }

    /// Asks for a restart until it happens.
    fn restart(&self, argument: Option<&str>) {
        for _ in 0..10 {
            self.state.restart(argument);
            if self.state.settings.reboot_command.is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_secs(120));
            tracing::warn!("still running two minutes after the restart request; asking again");
        }
    }

    fn rolled_back(&self, why: String) {
        let Some(p) = self.pending() else { return };
        tracing::warn!(version = p.version, "release rolled back: {why}");
        self.note(|r| {
            if !p.going_back {
                r.block(&p.version, p.build.as_deref());
            }
            r.finish(entry(&p, UpdateOutcome::RolledBack, Some(why)));
        });
        self.set(UpdatePhase::Idle, None);
    }

    // --- Jobs ------------------------------------------------------------

    fn job(&mut self, job: Job) {
        let result = match job {
            Job::Check => self.check().map(|()| None),
            Job::Install {
                bundle: Some(b),
                allow_downgrade,
            } => self.install_local(&b, allow_downgrade).map(|()| None),
            Job::Install { bundle: None, .. } => self.install_offered(),
            Job::GoBack => self.go_back().map(|()| None),
        };
        match result {
            Ok(message) => self.settle(message),
            Err(e) => {
                tracing::warn!("{e}");
                self.settle(Some(sentence(&e)));
            }
        }
    }

    /// Back to rest after a job: `Ready` if a release waits, else `Idle`.
    fn settle(&self, message: Option<String>) {
        let phase = match self.pending() {
            Some(p) if p.stage == Stage::Installed => UpdatePhase::Ready,
            _ if self.up().phase() == UpdatePhase::Rebooting => return,
            _ => UpdatePhase::Idle,
        };
        self.set(phase, message);
    }

    /// Asks the update server and remembers its answer.
    fn check(&self) -> Result<(), String> {
        let cfg = self.state.update_config();
        self.set(UpdatePhase::Checking, None);
        let result = self.ask_server(&cfg);
        let now = unix_now();
        self.note(|r| {
            match &result {
                Ok(m) => {
                    let channel = cfg.channel.as_str().to_owned();
                    r.newest_seen.insert(channel.clone(), m.created);
                    let same = r
                        .offer
                        .take()
                        .filter(|o| o.channel == channel && m.release.as_ref() == Some(&o.release));
                    r.offer = same.or_else(|| {
                        m.release.clone().map(|release| Offer {
                            channel,
                            seen_at: now,
                            release,
                        })
                    });
                    r.failing_since = None;
                }
                Err(_) => {
                    r.failing_since.get_or_insert(now);
                }
            }
            r.last_check = Some(LastCheck {
                at: now,
                ok: result.is_ok(),
                message: match &result {
                    Ok(_) => "ok".into(),
                    Err(e) => e.clone(),
                },
            });
        });
        result.map(|_| ())
    }

    fn ask_server(&self, cfg: &UpdateConfig) -> Result<manifest::Manifest, String> {
        let keys = read_keys(self.root());
        let url = self
            .up()
            .url(cfg)
            .ok_or("this image has no update server")?;
        if keys.is_empty() {
            return Err("this image has no key to check updates with".into());
        }
        let synced = ruddi_sys::clock_status().is_ok_and(|c| c.synced);
        if self.policy().need_synced_clock && !synced {
            return Err("the clock is not synchronised yet".into());
        }
        let (compatible, newest_seen) = {
            let s = self.up().lock();
            let compatible = s.slots.as_ref().map(|x| x.compatible.clone());
            let seen = s.record.newest_seen.get(cfg.channel.as_str()).copied();
            (
                compatible.ok_or("the system slots are not known")?,
                seen.unwrap_or(0),
            )
        };
        let base = format!("{url}/{}/{compatible}.json", cfg.channel.as_str());
        let (bytes, signature) = self.fetch(&base)?;
        manifest::verify(
            &keys,
            &bytes,
            &signature,
            manifest::Expect {
                compatible: &compatible,
                channel: cfg.channel,
                now: unix_now(),
                newest_seen,
            },
        )
    }

    /// Downloads the manifest and its signature in a separate, unprivileged
    /// service. Nothing it leaves behind is trusted.
    fn fetch(&self, manifest_url: &str) -> Result<(Vec<u8>, String), String> {
        let conf = format!(
            "# Written by ruddi-sysd for {FETCH_UNIT}.\n\
             url = \"{manifest_url}\"\noutput = \"{FETCH_DIR}/manifest.json\"\n\
             url = \"{manifest_url}.minisig\"\noutput = \"{FETCH_DIR}/manifest.minisig\"\n"
        );
        fsutil::write_atomic(&self.root().path(FETCH_CONF), conf.as_bytes(), 0o644)
            .map_err(|e| format!("could not prepare the download: {e}"))?;
        let started = exec::run(
            &self.state.settings.tools.systemctl,
            &["start", FETCH_UNIT],
            Duration::from_secs(300),
        )
        .map_err(|e| e.to_string())?;
        let file = |name: &str, max| {
            fsutil::read_untrusted(&self.root().path(&format!("{FETCH_DIR}/{name}")), max)
        };
        if !started.success {
            let why = file("error", 4096)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .and_then(|t| Some(t.lines().rfind(|l| !l.trim().is_empty())?.to_owned()))
                .map(|l| l.chars().filter(|c| !c.is_control()).take(200).collect())
                .unwrap_or_else(|| started.last_line());
            return Err(format!("the update server could not be reached: {why}"));
        }
        let read = |name: &str, max| {
            file(name, max).map_err(|e| format!("bad answer from the update server: {e}"))
        };
        let manifest = read("manifest.json", manifest::MAX_MANIFEST)?;
        let signature = String::from_utf8(read("manifest.minisig", manifest::MAX_SIGNATURE)?)
            .map_err(|_| "bad answer from the update server: unreadable signature")?;
        Ok((manifest, signature))
    }

    /// `update_install` without a file: the newest release of the channel,
    /// also one that failed before, because a person asked for it.
    fn install_offered(&self) -> Result<Option<String>, String> {
        let checked = self.check();
        let cfg = self.state.update_config();
        let offered = {
            let s = self.up().lock();
            self.up().offered(&s, &cfg).map(|o| o.release.clone())
        };
        // Already in the other slot: only the restart is missing.
        if let Some(p) = self.pending().filter(|p| p.stage == Stage::Installed)
            && offered
                .as_ref()
                .is_none_or(|r| r.version == p.version && r.build == p.build)
        {
            self.start_trial(p)?;
            return Ok(None);
        }
        checked?;
        let Some(release) = offered else {
            return Ok(Some("This is the newest release.".into()));
        };
        self.install_release(&release)?;
        let p = self.pending().ok_or("the install left nothing to start")?;
        self.start_trial(p)?;
        Ok(None)
    }

    fn install_release(&self, r: &Release) -> Result<(), String> {
        if !manifest::step_allowed(r, self.up().version()) {
            return Err(format!(
                "release {} needs release {} or newer first",
                r.version,
                r.min_version.as_deref().unwrap_or("?")
            ));
        }
        self.install(
            &r.bundle,
            Some(&r.manifest_hash),
            &r.version,
            r.build.as_deref(),
        )
    }

    fn install_local(&self, bundle: &str, allow_downgrade: bool) -> Result<(), String> {
        self.set(UpdatePhase::Installing, Some("Checking the bundle.".into()));
        let info = self.rauc.info(bundle).map_err(|e| e.to_string())?;
        let (compatible, build) = {
            let s = self.up().lock();
            (
                s.slots.as_ref().map(|x| x.compatible.clone()),
                self.up().running(&s).map(str::to_owned),
            )
        };
        if compatible.as_deref() != Some(info.compatible.as_str()) {
            return Err(format!(
                "this bundle is for {}, not for this device",
                info.compatible
            ));
        }
        let newer = manifest::is_newer(
            (&info.version, info.build.as_deref()),
            (self.up().version(), build.as_deref()),
        );
        if newer != Some(true) && !allow_downgrade {
            return Err(format!(
                "release {} is not newer than the running release {}",
                info.version,
                self.up().version()
            ));
        }
        self.install(bundle, None, &info.version, info.build.as_deref())?;
        let p = self.pending().ok_or("the install left nothing to start")?;
        self.start_trial(p)
    }

    /// Writes a bundle into the other slot.
    fn install(
        &self,
        source: &str,
        hash: Option<&str>,
        version: &str,
        build: Option<&str>,
    ) -> Result<(), String> {
        tracing::info!(version, source, "installing");
        self.set(
            UpdatePhase::Installing,
            Some(format!("Installing release {version}.")),
        );
        let from_build = {
            let s = self.up().lock();
            self.up().running(&s).map(str::to_owned)
        };
        let mut p = Pending {
            version: version.into(),
            build: build.map(str::to_owned),
            from_version: self.up().version().to_owned(),
            from_build,
            ..Pending::default()
        };
        // The slot is about to be overwritten, whatever was waiting in it.
        self.note(|r| r.pending = None);
        if let Some(slots) = &mut self.up().lock().slots {
            slots.forget_other();
        }
        let result = self.rauc.install(source, hash, |percent, _| {
            self.up().lock().percent = Some(percent);
        });
        let result = result.and_then(|()| {
            let slots = self.refresh().map_err(|e| e.to_string())?;
            let other = slots.other().ok_or("there is no other slot")?;
            if !other.bootable || other.version.as_deref() != Some(version) {
                return Err(format!(
                    "the other slot holds {} after the install",
                    other.version.as_deref().unwrap_or("nothing usable")
                ));
            }
            p.to_slot.clone_from(&other.bootname);
            Ok(())
        });
        match result {
            Ok(()) => {
                tracing::info!(version, slot = p.to_slot, "installed");
                self.update_record(|r| r.pending = Some(p))
                    .map_err(|e| format!("could not store the update record: {e}"))
            }
            Err(e) => {
                let _ = self.refresh();
                self.note(|r| r.finish(entry(&p, UpdateOutcome::Failed, Some(e.clone()))));
                Err(format!("installing release {version} failed: {e}"))
            }
        }
    }

    fn go_back(&self) -> Result<(), String> {
        if let Some(p) = self.pending() {
            // The other slot holds a newer release, not the previous one.
            return Err(format!(
                "the previous release is gone: release {} is installed in its place",
                p.version
            ));
        }
        let slots = self.refresh().map_err(|e| e.to_string())?;
        let other = slots.other().ok_or("there is no other slot")?;
        if !other.bootable {
            return Err("the other slot does not hold a complete release".into());
        }
        let from_build = {
            let s = self.up().lock();
            self.up().running(&s).map(str::to_owned)
        };
        self.start_trial(Pending {
            // Factory slots carry no version: both hold the card's release.
            version: other.version.clone().unwrap_or_else(|| "previous".into()),
            build: other.build.clone(),
            from_version: self.up().version().to_owned(),
            from_build,
            to_slot: other.bootname.clone(),
            going_back: true,
            ..Pending::default()
        })
    }

    /// Restarts into the other slot for one boot.
    fn start_trial(&self, mut p: Pending) -> Result<(), String> {
        if !self.armed() {
            self.rauc.arm_other().map_err(|e| e.to_string())?;
        }
        if self.root().read(ARMED_FILE).as_deref().map(str::trim) != Some(p.to_slot.as_str()) {
            return Err("the other slot could not be prepared for a trial start".into());
        }
        p.stage = Stage::Trial;
        p.attempts += 1;
        p.boot_id = self.state.boot_id();
        p.failure = None;
        p.had_config = self.state.config_source() == Source::Current;
        p.had_network = health::has_network();
        let text = format!("Restarting into release {}.", p.version);
        // Without the record a failed trial could not be reported or
        // counted, so then the device stays as it is.
        self.update_record(|r| r.pending = Some(p))
            .map_err(|e| format!("could not store the update record: {e}"))?;
        tracing::info!("{text}");
        self.set(UpdatePhase::Rebooting, Some(text));
        self.restart(Some(TRYBOOT));
        Ok(())
    }

    // --- Schedule --------------------------------------------------------

    /// Works out the next nightly run and shows it in the status.
    fn plan(&self, cfg: &UpdateConfig, now: u64) -> Option<u64> {
        let at = cfg.time_of_day()?;
        let delay = self.delay();
        let zone = schedule::load_zone(
            &self.root().path("/usr/share/zoneinfo"),
            &self.state.timezone(),
        );
        let on = cfg.mode != UpdateMode::Off && self.up().configured(cfg);
        let last = self.up().lock().record.last_check.clone();
        let mut run = schedule::run_time(&zone, now, at, delay);
        if last.as_ref().is_some_and(|c| c.ok && c.at >= run) {
            // Done tonight; show the next one.
            run = schedule::run_time(&zone, run + schedule::WINDOW_SECS, at, delay);
        }
        self.up().lock().next_run = on.then_some(run);
        Some(run)
    }

    fn tick(&mut self) {
        let cfg = self.state.update_config();
        let now = unix_now();
        let Some(run) = self.plan(&cfg, now) else {
            return;
        };
        let on = cfg.mode != UpdateMode::Off && self.up().configured(&cfg);

        let pending = self.pending().filter(|p| p.stage == Stage::Installed);
        if let Some(p) = &pending {
            self.reword(&p.version, cfg.mode);
        }
        let waiting = pending.is_some();
        let due = now >= run;
        if due && waiting && cfg.mode == UpdateMode::Install {
            // Also without an update server: a local bundle may be waiting.
            if self.spaced() {
                self.nightly_restart();
            }
            return;
        }
        if !on || !self.clock_ok() {
            return;
        }
        if due {
            if self.spaced() {
                self.nightly(&cfg, run + schedule::WINDOW_SECS);
            }
            return;
        }
        // Once per start: devices that are off at night still learn about
        // new releases. They are shown, not installed, in the daytime.
        if !self.caught_up && self.state.uptime() >= CATCH_UP_AFTER_SECS {
            self.caught_up = true;
            let last = self.up().lock().record.last_check.clone();
            if last.is_none_or(|c| !c.ok || now.saturating_sub(c.at) >= DAY) {
                self.job(Job::Check);
            }
        }
    }

    /// Says again when a waiting release starts, after the setting changed.
    fn reword(&self, version: &str, mode: UpdateMode) {
        let old = waiting_text(
            version,
            if mode == UpdateMode::Install {
                UpdateMode::Check
            } else {
                UpdateMode::Install
            },
        );
        let mut s = self.up().lock();
        if s.phase == UpdatePhase::Ready && s.message.as_ref() == Some(&old) {
            s.message = Some(waiting_text(version, mode));
        }
    }

    /// Whether updates may install by themselves, asked again at every step
    /// of the nightly run: the owner can switch while it works.
    fn automatic(&self) -> bool {
        self.state.update_config().mode == UpdateMode::Install
    }

    fn clock_ok(&self) -> bool {
        !self.policy().need_synced_clock || ruddi_sys::clock_status().is_ok_and(|c| c.synced)
    }

    /// At most one try per half hour.
    fn spaced(&mut self) -> bool {
        if self.last_try.is_some_and(|t| t.elapsed() < RETRY) {
            return false;
        }
        self.last_try = Some(Instant::now());
        true
    }

    /// This device's own delay after the nightly time, drawn once.
    fn delay(&self) -> u32 {
        if let Some(d) = self.up().lock().record.delay_secs {
            return d.min(schedule::SPREAD_SECS);
        }
        let mut raw = [0u8; 4];
        let _ = rustix::rand::getrandom(&mut raw, rustix::rand::GetRandomFlags::empty());
        let d = u32::from_le_bytes(raw) % schedule::SPREAD_SECS;
        self.note(|r| r.delay_secs = Some(d));
        d
    }

    fn nightly_restart(&self) {
        let Some(p) = self.pending() else { return };
        if let Err(e) = self.start_trial(p) {
            tracing::warn!("{e}");
            self.settle(Some(sentence(&e)));
        }
    }

    fn nightly(&self, cfg: &UpdateConfig, window_end: u64) {
        if let Err(e) = self.check() {
            tracing::warn!("update check: {e}");
            self.settle(Some(sentence(&e)));
            return;
        }
        let release = {
            let s = self.up().lock();
            self.up()
                .offered(&s, cfg)
                .map(|o| o.release.clone())
                .filter(|r| !s.record.is_blocked(&r.version, r.build.as_deref()))
        };
        let Some(release) = release.filter(|_| self.automatic()) else {
            self.settle(None);
            return;
        };
        if let Err(e) = self.install_release(&release) {
            tracing::warn!("{e}");
            self.settle(Some(sentence(&e)));
            return;
        }
        if self.automatic() && unix_now() < window_end {
            self.nightly_restart();
        } else if let Ok(slots) = self.refresh() {
            // A very slow download, or updates are manual by now: do not
            // restart without being asked.
            self.ready(&slots);
        }
    }
}

/// About a release that is installed and waits for its start.
fn waiting_text(version: &str, mode: UpdateMode) -> String {
    let when = if mode == UpdateMode::Install {
        "It starts at the next nightly run."
    } else {
        "It starts when you install the update."
    };
    format!("Release {version} is in the other system slot. {when}")
}

fn entry(p: &Pending, outcome: UpdateOutcome, reason: Option<String>) -> UpdateRecord {
    UpdateRecord {
        at: unix_now(),
        version: p.version.clone(),
        from_version: p.from_version.clone(),
        outcome,
        reason,
    }
}

/// First letter in upper case, with a full stop.
fn sentence(s: &str) -> String {
    let mut c = s.chars();
    let mut out: String = c
        .next()
        .map(|f| f.to_uppercase().collect())
        .unwrap_or_default();
    out.push_str(c.as_str());
    if !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_facts() {
        let i =
            Image::parse("RUDDI_BUILD=rpi1\nRUDDI_VERSION=\"0.5.0\"\nRUDDI_UPDATE_URL=\nOTHER=x\n");
        assert_eq!(i.version.as_deref(), Some("0.5.0"));
        assert_eq!(i.update_url, None);
        let i = Image::parse("RUDDI_UPDATE_URL='https://u.example.org/ruddi'\n");
        assert_eq!(i.update_url.as_deref(), Some("https://u.example.org/ruddi"));
    }

    #[test]
    fn sentences() {
        assert_eq!(sentence("the clock is wrong"), "The clock is wrong.");
        assert_eq!(sentence("Done."), "Done.");
        assert_eq!(sentence(""), ".");
    }
}
