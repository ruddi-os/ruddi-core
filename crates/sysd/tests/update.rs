//! Whole updates against stand-ins for RAUC, the boot firmware and the
//! update server: install, trial, commit, and every way it can go wrong.
//!
//! `Device` is a small model of the real thing. Its `rauc` follows the
//! contract in `src/update/rauc.rs` (checked against the real RAUC and the
//! image's tryboot backend by `tools/update-test.sh`), and `Device::boot`
//! does what the firmware does: one start with `0 tryboot` runs the armed
//! slot, any other start runs the default slot.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ruddi_common::diag::DiagId;
use ruddi_common::sysreq::{UpdateOutcome, UpdatePhase, UpdateStatusReport};
use ruddi_common::unix_now;
use ruddi_sysd::bootsel::Bootsel;
use ruddi_sysd::collect::SysRoot;
use ruddi_sysd::network::Actions;
use ruddi_sysd::state::{Paths, Settings, State, Tools};
use ruddi_sysd::update::{self, Job, Policy, Refused};

/// Answers like RAUC 1.15.2 with the ruddi-os tryboot backend. `$W` holds
/// one small file per fact.
const RAUC: &str = r#"#!/bin/sh
W=@W@; ARMED=@W@/root/run/ruddi/tryboot-pending
g() { cat "$W/$1" 2>/dev/null; }
booted=$(g booted); default=$(g default)
[ "$booted" = A ] && other=B || other=A
slot() { # letter index
  st=good; [ -s "$W/bad-$1" ] && st=bad
  v=$(g "version-$1")
  if [ -n "$v" ]; then ss="{\"bundle\":{\"version\":\"$v\",\"build\":\"$(g "build-$1")\"},\"status\":\"ok\"}"; else ss='{}'; fi
  printf '{"rootfs.%s":{"bootname":"%s","parent":null,"boot_status":"%s","slot_status":%s}},' "$2" "$1" "$st" "$ss"
  printf '{"boot.%s":{"bootname":null,"parent":"rootfs.%s","boot_status":null,"slot_status":%s}}' "$2" "$2" "$ss"
}
case "$1 $2" in
"status --detailed")
  p=$default; [ -s "$ARMED" ] && p=$(cat "$ARMED"); [ "$p" = A ] && i=0 || i=1
  printf '{"compatible":"ruddi-test","booted":"%s","boot_primary":"rootfs.%s","slots":[%s,%s]}' "$booted" "$i" "$(slot A 0)" "$(slot B 1)" ;;
"status mark-good") : >"$W/bad-$booted"; : >"$ARMED"; [ -e "$W/no-commit" ] || echo "$booted" >"$W/default" ;;
"status mark-bad") echo bad >"$W/bad-$booted" ;;
"status mark-active") : >"$W/bad-$other"; echo "$other" >"$ARMED" ;;
"info --output-format=json") cat "$3" 2>/dev/null || { echo "No such file: $3" >&2; exit 1; } ;;
"install --progress")
  shift 2; echo "$*" >>"$W/installs"
  echo bad >"$W/bad-$other"; : >"$W/version-$other"
  echo installing; echo "  0% Installing"; echo " 50% Copying image to rootfs.1"
  while [ -e "$W/slow" ]; do sleep 0.02; done
  if [ -e "$W/fail-install" ]; then echo "100% Installing failed."; echo "LastError: signature verification failed"; exit 1; fi
  g next-version >"$W/version-$other"; g next-build >"$W/build-$other"
  : >"$W/bad-$other"; echo "$other" >"$ARMED"; echo "100% Installing done." ;;
*) echo "unexpected: $*" >&2; exit 9 ;;
esac
"#;

/// Starts the download unit by copying what the "server" has.
const SYSTEMCTL: &str = r#"#!/bin/sh
W=@W@
case "$1" in
start) [ "$2" = ruddi-update-fetch.service ] || exit 9
  D=@W@/root/run/ruddi-update; mkdir -p "$D"
  cp "$W/root/run/ruddi/update-fetch.conf" "$W/asked"
  if [ -e "$W/offline" ]; then echo "curl: (6) Could not resolve host" >"$D/error"; exit 1; fi
  cp -P "$W/server/manifest.json" "$W/server/manifest.minisig" "$D"/ ;;
is-active) [ ! -e "$W/down-$3" ] ;;
*) exit 9 ;;
esac
"#;

/// The restart command only writes down what it was asked.
const REBOOT: &str = "#!/bin/sh\necho \"r $*\" >>@W@/reboots\n";

struct Dns {
    addr: SocketAddr,
    works: Arc<AtomicBool>,
}

impl Dns {
    fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let works = Arc::new(AtomicBool::new(true));
        let w = works.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = socket.recv_from(&mut buf) {
                buf[2] |= 0x80;
                buf[3] = if w.load(Ordering::Relaxed) { 0 } else { 2 };
                buf[7] = 1;
                let _ = socket.send_to(&buf[..n], from);
            }
        });
        Self { addr, works }
    }
}

struct Device {
    dir: tempfile::TempDir,
    dns: Dns,
    boots: u32,
    /// How often the updater looks at the clock. Long, so that a test that
    /// runs at 04:30 sees no nightly run.
    tick: Duration,
    state: Arc<State>,
}

const NEVER: Duration = Duration::from_secs(3600);

fn put(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

impl Device {
    /// Runs 0.5.0 from slot A; both slots are as on the card image.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let w = dir.path();
        for (name, script) in [("rauc", RAUC), ("systemctl", SYSTEMCTL), ("reboot", REBOOT)] {
            let path = w.join("tools").join(name);
            put(&path, &script.replace("@W@", w.to_str().unwrap()));
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        put(&w.join("default"), "A\n");
        put(&w.join("booted"), "A\n");
        put(&w.join("image-A"), "0.5.0");
        put(&w.join("image-B"), "0.5.0");
        put(
            &w.join("root/usr/lib/ruddi/update-keys/test.pub"),
            include_str!("../../common/tests/update/test.pub"),
        );
        put(
            &w.join("server/manifest.json"),
            include_str!("../../common/tests/update/ruddi-test.json"),
        );
        put(
            &w.join("server/manifest.minisig"),
            include_str!("../../common/tests/update/ruddi-test.json.minisig"),
        );
        // What the server's bundle contains.
        put(&w.join("next-version"), "0.6.0");
        put(&w.join("next-build"), "20270115120000");
        let dns = Dns::start();
        let state = Self::start_sysd(w, &dns, 1, NEVER);
        Self {
            dir,
            dns,
            boots: 1,
            tick: NEVER,
            state,
        }
    }

    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }

    fn read(&self, p: &str) -> String {
        std::fs::read_to_string(self.path(p))
            .unwrap_or_default()
            .trim()
            .to_owned()
    }

    fn start_sysd(w: &Path, dns: &Dns, boot: u32, tick: Duration) -> Arc<State> {
        let booted = std::fs::read_to_string(w.join("booted")).unwrap();
        let version = std::fs::read_to_string(w.join(format!("image-{}", booted.trim()))).unwrap();
        put(
            &w.join("root/usr/lib/ruddi/build.conf"),
            &format!(
                "RUDDI_VERSION={version}\nRUDDI_UPDATE_URL=https://updates.example.org/ruddi/\n"
            ),
        );
        put(
            &w.join("root/proc/sys/kernel/random/boot_id"),
            &format!("boot-{boot}\n"),
        );
        std::fs::create_dir_all(w.join("root/run/ruddi")).unwrap();
        let settings = Settings {
            paths: Paths {
                data_dir: w.join("data"),
                socket: w.join("sysd.sock"),
                clock_epoch_file: w.join("clock-epoch"),
                kmsg: w.join("no-kmsg"),
                networkd_dir: w.join("run-networkd"),
                dnsd_config: w.join("root/run/ruddi/dnsd.toml"),
                dhcpd_config: w.join("root/run/ruddi/dhcpd.toml"),
            },
            sysroot: SysRoot::new(w.join("root")),
            tools: Tools::in_dir(&w.join("tools")),
            update_policy: Policy {
                tick,
                poll: Duration::from_millis(20),
                stable: Duration::from_millis(200),
                deadline_secs: 2,
                dns: dns.addr,
                http: "127.0.0.1:1".parse().unwrap(),
                need_synced_clock: false,
            },
            bootsel: Bootsel::Dir(w.join("bootsel")),
            admin_uids: vec![],
            reboot_command: vec![w.join("tools/reboot").to_str().unwrap().into()],
            actions: Actions::recorder().0,
        };
        let state = State::open(settings, 0).unwrap();
        update::spawn(state.clone());
        state
    }

    /// The device starts again, on the slot that the firmware would pick.
    fn boot(&mut self, tryboot: bool) {
        let armed = self.read("root/run/ruddi/tryboot-pending");
        let slot = if tryboot && !armed.is_empty() {
            armed
        } else {
            self.read("default")
        };
        // The slots now hold what was installed.
        for s in ["A", "B"] {
            let v = self.read(&format!("version-{s}"));
            if !v.is_empty() {
                put(&self.path(&format!("image-{s}")), &v);
            }
        }
        put(&self.path("booted"), &slot);
        // /run is empty after a restart.
        put(&self.path("root/run/ruddi/tryboot-pending"), "");
        self.boots += 1;
        self.state = Self::start_sysd(self.dir.path(), &self.dns, self.boots, self.tick);
    }

    fn reboots(&self) -> Vec<String> {
        self.read("reboots").lines().map(str::to_owned).collect()
    }

    /// Waits for sysd to ask for a restart (the `n`th) and does it. Returns
    /// whether it was a trial start.
    fn follow_reboot(&mut self, n: usize) -> bool {
        wait("a restart request", || self.reboots().len() >= n);
        let last = self.reboots().pop().unwrap();
        let tryboot = match last.as_str() {
            "r --reboot-argument=0 tryboot" => true,
            "r" => false,
            other => panic!("unexpected restart: {other}"),
        };
        self.boot(tryboot);
        tryboot
    }

    fn status(&self) -> UpdateStatusReport {
        self.state.update_status()
    }

    fn wait_phase(&self, phase: UpdatePhase) -> UpdateStatusReport {
        wait(&format!("{phase:?}"), || {
            let s = self.status();
            s.phase == phase && !s.current.slot.is_empty()
        });
        self.status()
    }

    fn wait_history(&self, n: usize) -> UpdateStatusReport {
        wait("a history entry", || self.status().history.len() >= n);
        self.wait_at_rest();
        self.status()
    }

    fn wait_at_rest(&self) {
        wait("an idle updater", || {
            let s = self.status();
            matches!(s.phase, UpdatePhase::Idle | UpdatePhase::Ready) && !s.current.slot.is_empty()
        });
    }

    fn request(&self, job: Job) {
        self.wait_at_rest();
        self.state.updates.request(job).unwrap();
    }

    fn install(&self) {
        self.request(Job::Install {
            bundle: None,
            allow_downgrade: false,
        });
    }

    fn change_config(&self, from: &str, to: &str) {
        let text = self.state.config_reply().text;
        assert!(text.contains(from), "{from}: {text}");
        self.state
            .apply_config(&text.replace(from, to), None, None)
            .unwrap();
    }

    fn set_mode(&self, from: &str, to: &str) {
        self.change_config(&format!("mode = \"{from}\""), &format!("mode = \"{to}\""));
    }

    fn check_again(&self) {
        let message = |d: &Self| d.status().last_check.map(|c| (c.at, c.message));
        put(&self.path("asked"), "");
        self.request(Job::Check);
        wait("a question to the server", || {
            !self.read("asked").is_empty()
        });
        self.wait_at_rest();
        assert!(message(self).is_some());
    }

    fn has_diag(&self, id: DiagId) -> bool {
        self.state.sample();
        self.state.diagnostics().active.iter().any(|d| d.id == id)
    }
}

fn wait(what: &str, mut done: impl FnMut() -> bool) {
    let t = Instant::now();
    while !done() {
        assert!(t.elapsed() < Duration::from_secs(20), "no {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_good_release_is_installed_checked_and_kept() {
    let mut d = Device::new();
    let s = d.wait_phase(UpdatePhase::Idle);
    assert_eq!((s.current.slot.as_str(), s.configured), ("A", true));
    assert_eq!(s.current.version.as_deref(), Some("0.5.0"));
    d.install();
    assert!(d.follow_reboot(1), "one trial start");
    assert_eq!(d.read("booted"), "B");
    assert_eq!(d.read("default"), "A", "not kept before it was checked");
    let s = d.wait_history(1);
    assert_eq!(s.history[0].outcome, UpdateOutcome::Committed);
    assert_eq!(s.history[0].version, "0.6.0");
    assert_eq!(s.history[0].from_version, "0.5.0");
    assert_eq!(s.current.version.as_deref(), Some("0.6.0"));
    assert_eq!(d.read("default"), "B");
    assert!(s.available.is_none(), "nothing newer");
    // The bundle was tied to the hash in the signed manifest.
    assert_eq!(
        d.read("installs"),
        "--require-manifest-hash=34741d3963f6ac5ae2ecac1ad1eccf39fac0a0d66ddde8452c7ba4160e4eb2a3 \
         https://updates.example.org/bundles/ruddi-test-0.6.0.raucb"
    );
    assert!(
        d.read("asked")
            .contains("url = \"https://updates.example.org/ruddi/stable/ruddi-test.json\"\n")
    );
    // An ordinary restart stays on it.
    d.boot(false);
    assert_eq!(d.read("booted"), "B");
    let s = d.wait_phase(UpdatePhase::Idle);
    assert_eq!(s.history.len(), 1);
    assert_eq!(d.reboots().len(), 1);
}

#[test]
fn a_release_that_does_not_answer_dns_is_rolled_back_and_not_tried_again() {
    let mut d = Device::new();
    d.install();
    wait("a restart request", || d.reboots().len() == 1);
    d.dns.works.store(false, Ordering::Relaxed);
    assert!(d.follow_reboot(1));
    d.wait_phase(UpdatePhase::Verifying);
    // sysd gives up by itself and asks for a plain restart.
    assert!(!d.follow_reboot(2));
    d.dns.works.store(true, Ordering::Relaxed);
    assert_eq!(d.read("booted"), "A");
    let s = d.wait_history(1);
    assert_eq!(s.history[0].outcome, UpdateOutcome::RolledBack);
    let reason = s.history[0].reason.clone().unwrap();
    assert!(reason.contains("DNS server"), "{reason}");
    assert!(s.available.unwrap().failed_before);
    assert!(d.has_diag(DiagId::UpdateRolledBack));
    d.state.dismiss_update_notice().unwrap();
    assert!(!d.has_diag(DiagId::UpdateRolledBack));
    // A person can still insist, and then it works.
    d.install();
    assert!(d.follow_reboot(3));
    let s = d.wait_history(2);
    assert_eq!(s.history[0].outcome, UpdateOutcome::Committed);
}

#[test]
fn a_release_that_hangs_gets_one_more_try() {
    let mut d = Device::new();
    d.install();
    // The new release never gets as far as sysd: the watchdog restarts the
    // device, and that is a normal start.
    wait("a restart request", || d.reboots().len() == 1);
    d.boot(false);
    assert_eq!(d.read("booted"), "A");
    let s = d.wait_phase(UpdatePhase::Ready);
    assert!(s.history.is_empty());
    d.install();
    wait("a restart request", || d.reboots().len() == 2);
    d.boot(false);
    let s = d.wait_history(1);
    assert_eq!(s.history[0].outcome, UpdateOutcome::RolledBack);
    assert_eq!(d.read("installs").lines().count(), 1, "installed only once");
}

#[test]
fn power_cut_after_the_commit_is_still_a_success() {
    let mut d = Device::new();
    d.install();
    wait("a restart request", || d.reboots().len() == 1);
    // On the trial the slot became the default, then the power went away
    // before sysd could write it down.
    put(&d.path("default"), "B");
    d.boot(false);
    let s = d.wait_history(1);
    assert_eq!(s.history[0].outcome, UpdateOutcome::Committed);
}

#[test]
fn a_boot_setting_that_cannot_be_changed_leads_back() {
    let mut d = Device::new();
    put(&d.path("no-commit"), "");
    d.install();
    assert!(d.follow_reboot(1));
    assert!(!d.follow_reboot(2));
    let s = d.wait_history(1);
    assert_eq!(s.history[0].outcome, UpdateOutcome::RolledBack);
    assert!(s.history[0].reason.clone().unwrap().contains("default"));
}

#[test]
fn a_failed_install_changes_nothing() {
    let d = Device::new();
    put(&d.path("fail-install"), "");
    d.install();
    let s = d.wait_history(1);
    assert_eq!(s.history[0].outcome, UpdateOutcome::Failed);
    let reason = s.history[0].reason.clone().unwrap();
    assert_eq!(reason, "signature verification failed");
    assert!(!s.other.unwrap().bootable);
    assert!(d.has_diag(DiagId::UpdateFailed));
    assert!(d.reboots().is_empty());
}

#[test]
fn going_back_and_not_being_updated_again() {
    let mut d = Device::new();
    d.install();
    assert!(d.follow_reboot(1));
    d.wait_history(1);
    d.request(Job::GoBack);
    assert!(d.follow_reboot(2), "also the old release is only on trial");
    let s = d.wait_history(2);
    assert_eq!(d.read("default"), "A");
    assert_eq!(s.current.version.as_deref(), Some("0.5.0"));
    assert_eq!(s.history[0].outcome, UpdateOutcome::Committed);
    assert_eq!(s.history[0].from_version, "0.6.0");
    assert!(!d.has_diag(DiagId::UpdateRolledBack));
    d.check_again();
    assert!(
        d.status().available.unwrap().failed_before,
        "skipped at night"
    );
}

#[test]
fn an_unusable_other_slot_is_never_started() {
    let d = Device::new();
    put(&d.path("bad-B"), "bad");
    d.request(Job::GoBack);
    wait("a message", || d.status().message.is_some());
    assert!(d.status().message.unwrap().contains("complete release"));
    assert!(d.reboots().is_empty());
}

#[test]
fn checks_that_fail_are_explained() {
    let d = Device::new();
    let last = |d: &Device| d.status().last_check.unwrap();
    put(&d.path("offline"), "");
    d.check_again();
    let c = last(&d);
    assert!(
        !c.ok && c.message.contains("Could not resolve host"),
        "{c:?}"
    );
    std::fs::remove_file(d.path("offline")).unwrap();
    // A server that lies.
    let good = d.read("server/manifest.json");
    put(
        &d.path("server/manifest.json"),
        &good.replace("0.6.0", "0.7.0"),
    );
    d.check_again();
    let c = last(&d);
    assert!(!c.ok && c.message.contains("not signed"), "{c:?}");
    assert!(d.status().available.is_none());
    d.install();
    wait("a message", || d.status().message.is_some());
    assert_eq!(d.read("installs"), "");
    // A link where the download should be: a hostile helper process must
    // not make sysd read other files.
    std::fs::remove_file(d.path("server/manifest.json")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", d.path("server/manifest.json")).unwrap();
    d.check_again();
    let c = last(&d);
    assert!(!c.ok && c.message.contains("bad answer"), "{c:?}");
}

#[test]
fn local_bundles() {
    let mut d = Device::new();
    let bundle = d.path("local.raucb");
    let info = |compatible: &str, version: &str| {
        format!(r#"{{"compatible":"{compatible}","version":"{version}","build":"1"}}"#)
    };
    let install = |d: &Device, allow_downgrade| {
        d.request(Job::Install {
            bundle: Some(bundle.to_str().unwrap().into()),
            allow_downgrade,
        });
    };
    let refused = |d: &Device, why: &str| {
        wait(why, || d.status().message.is_some_and(|m| m.contains(why)));
        d.wait_phase(UpdatePhase::Idle);
    };
    put(&bundle, &info("ruddi-rpi1", "0.6.0"));
    install(&d, false);
    refused(&d, "for ruddi-rpi1");
    put(&bundle, &info("ruddi-test", "0.4.0"));
    install(&d, false);
    refused(&d, "not newer");
    put(&d.path("next-version"), "0.4.0");
    install(&d, true);
    assert!(d.follow_reboot(1));
    let s = d.wait_history(1);
    assert_eq!(s.history[0].version, "0.4.0");
    assert_eq!(s.history[0].outcome, UpdateOutcome::Committed);
}

#[test]
fn one_job_at_a_time() {
    let mut d = Device::new();
    d.install();
    wait("a restart request", || d.reboots().len() == 1);
    d.dns.works.store(false, Ordering::Relaxed);
    assert!(d.follow_reboot(1));
    d.wait_phase(UpdatePhase::Verifying);
    assert_eq!(
        d.state.updates.request(Job::Check),
        Err(Refused::Busy(UpdatePhase::Verifying))
    );
}

#[test]
fn a_system_without_rauc_has_no_updates() {
    let d = Device::new();
    let w = d.path("dev");
    put(&w.join("booted"), "A");
    put(&w.join("image-A"), "0.5.0");
    let state = Device::start_sysd(&w, &d.dns, 1, NEVER);
    wait("a message", || state.update_status().message.is_some());
    assert_eq!(
        state.updates.request(Job::GoBack),
        Err(Refused::Unavailable)
    );
}

/// A device whose nightly run is due now.
fn at_night(mode: &str) -> Device {
    let mut d = Device::new();
    d.wait_phase(UpdatePhase::Idle);
    // Make "now" the configured time, in the device's zone (UTC).
    let minute = unix_now() / 60 % 1440;
    let time = format!("{:02}:{:02}", minute / 60, minute % 60);
    d.change_config("04:30", &time);
    d.set_mode("install", mode);
    // No delay for this device.
    put(&d.path("data/state/update.json"), r#"{"delay_secs":0}"#);
    d.tick = Duration::from_millis(20);
    d
}

#[test]
fn the_nightly_run_does_it_all_alone() {
    let mut d = at_night("install");
    d.boot(false);
    assert!(d.follow_reboot(1));
    let s = d.wait_history(1);
    assert_eq!(s.history[0].outcome, UpdateOutcome::Committed);
    // Done for tonight: the next run is tomorrow.
    wait("a plan", || {
        d.status()
            .next_check_at
            .is_some_and(|t| t > unix_now() + 80_000)
    });
    assert_eq!(d.reboots().len(), 1);
}

#[test]
fn the_next_check_is_known_right_after_the_start() {
    let d = Device::new();
    let next = || d.status().next_check_at;
    wait("a plan", || next().is_some());
    let ahead = next().unwrap().saturating_sub(unix_now());
    // Nightly, within a day and the spread of the start time.
    assert!(ahead <= 26 * 3600, "{ahead}");
}

#[test]
fn manual_updates_are_shown_and_wait_for_the_owner() {
    let mut d = at_night("check");
    d.boot(false);
    wait("an update", || d.status().available.is_some());
    // Shown at once, not only after some days as with automatic updates.
    assert!(d.has_diag(DiagId::UpdateAvailable));
    wait("the end of the nightly run", || {
        d.status()
            .next_check_at
            .is_some_and(|t| t > unix_now() + 80_000)
    });
    assert_eq!(d.status().phase, UpdatePhase::Idle);
    assert!(!d.path("installs").exists());
    assert!(d.reboots().is_empty());

    d.install();
    assert!(d.follow_reboot(1));
    let s = d.wait_history(1);
    assert_eq!(s.history[0].outcome, UpdateOutcome::Committed);
}

#[test]
fn turning_automatic_updates_off_during_the_nightly_run_stops_the_restart() {
    let mut d = at_night("install");
    put(&d.path("slow"), "");
    d.boot(false);
    d.wait_phase(UpdatePhase::Installing);
    d.set_mode("install", "check");
    std::fs::remove_file(d.path("slow")).unwrap();
    let s = d.wait_phase(UpdatePhase::Ready);
    let says = |d: &Device, what: &str| d.status().message.is_some_and(|m| m.contains(what));
    assert!(says(&d, "when you install the update"), "{s:?}");
    assert!(d.reboots().is_empty());
    // The text follows the setting.
    d.set_mode("check", "install");
    wait("the other text", || says(&d, "next nightly run"));
    d.set_mode("install", "check");
    wait("the first text", || says(&d, "when you install the update"));

    // The owner starts it; nothing is installed twice.
    d.install();
    assert!(d.follow_reboot(1));
    let s = d.wait_history(1);
    assert_eq!(s.history[0].outcome, UpdateOutcome::Committed);
    assert_eq!(d.read("installs").lines().count(), 1);
}
