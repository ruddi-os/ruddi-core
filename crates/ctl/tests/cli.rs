//! The real `ruddictl` against stand-ins for the two daemons.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::Command as Process;
use std::sync::{Arc, Mutex};

use ruddi_common::dnsctl;
use ruddi_common::ipc::{self, MAX_FRAME};
use ruddi_common::proto::{
    Command, ConfigReply, ErrorCode, ErrorReply, Outcome, Reply, Request, Response,
};
use ruddi_common::sysreq::{
    AvailableRelease, LastCheck, SlotInfo, UpdateOutcome, UpdatePhase, UpdateRecord,
    UpdateStatusReport,
};

type Seen<C> = Arc<Mutex<Vec<C>>>;

struct Device {
    dir: tempfile::TempDir,
    sysd: Seen<Command>,
    dnsd: Seen<dnsctl::Command>,
}

struct Ran {
    ok: bool,
    out: String,
    err: String,
}

/// The program, through the emulator when `tools/cross-test.sh` built it for
/// another processor.
fn ruddictl() -> Process {
    let program = env!("CARGO_BIN_EXE_ruddictl");
    let runner = std::env::vars()
        .find(|(k, _)| k.starts_with("CARGO_TARGET_") && k.ends_with("_RUNNER"))
        .map(|(_, v)| v);
    let mut words = runner.as_deref().unwrap_or_default().split_whitespace();
    match words.next() {
        Some(emulator) => {
            let mut p = Process::new(emulator);
            p.args(words).arg(program);
            p
        }
        None => Process::new(program),
    }
}

impl Device {
    fn new(
        answer: impl Fn(&Command, usize) -> Outcome + Send + 'static,
        dns: impl Fn(&dnsctl::Command) -> dnsctl::Outcome + Send + 'static,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let sysd: Seen<Command> = Arc::default();
        let dnsd: Seen<dnsctl::Command> = Arc::default();
        let listener = UnixListener::bind(dir.path().join("sysd.sock")).unwrap();
        let seen = sysd.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                while let Ok(Some(req)) = ipc::read_frame::<_, Request>(&mut s, MAX_FRAME) {
                    let n = seen.lock().unwrap().len();
                    let outcome = answer(&req.cmd, n);
                    seen.lock().unwrap().push(req.cmd);
                    let r = Response {
                        id: req.id,
                        outcome,
                    };
                    ipc::write_frame(&mut s, &r, MAX_FRAME).unwrap();
                }
            }
        });
        let listener = UnixListener::bind(dir.path().join("dnsd.sock")).unwrap();
        let seen = dnsd.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let req: dnsctl::Request =
                    ipc::read_frame(&mut s, dnsctl::MAX_FRAME).unwrap().unwrap();
                let outcome = dns(&req.cmd);
                seen.lock().unwrap().push(req.cmd);
                let r = dnsctl::Response {
                    id: req.id,
                    outcome,
                };
                ipc::write_frame(&mut s, &r, dnsctl::MAX_FRAME).unwrap();
            }
        });
        Self { dir, sysd, dnsd }
    }

    fn sysd(answer: impl Fn(&Command, usize) -> Outcome + Send + 'static) -> Self {
        Self::new(answer, |_| panic!("dnsd was asked"))
    }

    fn dnsd(dns: impl Fn(&dnsctl::Command) -> dnsctl::Outcome + Send + 'static) -> Self {
        Self::new(|_, _| panic!("sysd was asked"), dns)
    }

    fn run(&self, args: &[&str]) -> Ran {
        let o = ruddictl()
            .arg("--socket")
            .arg(self.dir.path().join("sysd.sock"))
            .arg("--dns-socket")
            .arg(self.dir.path().join("dnsd.sock"))
            .args(args)
            .current_dir(self.dir.path())
            .output()
            .unwrap();
        Ran {
            ok: o.status.success(),
            out: String::from_utf8(o.stdout).unwrap(),
            err: String::from_utf8(o.stderr).unwrap(),
        }
    }

    fn asked(&self) -> Vec<Command> {
        self.sysd.lock().unwrap().clone()
    }
}

fn phase(phase: UpdatePhase, message: &str, percent: Option<u8>) -> UpdateStatusReport {
    UpdateStatusReport {
        phase,
        percent,
        message: Some(message.into()),
        ..UpdateStatusReport::default()
    }
}

fn status(s: UpdateStatusReport) -> Outcome {
    Outcome::Ok(Reply::UpdateStatus(Box::new(s)))
}

#[test]
fn install_shows_progress_until_the_restart() {
    let d = Device::sysd(|_, n| match n {
        0 => Outcome::Ok(Reply::Accepted),
        1 => status(UpdateStatusReport {
            phase: UpdatePhase::Checking,
            ..UpdateStatusReport::default()
        }),
        2 => status(phase(
            UpdatePhase::Installing,
            "Installing 0.6.0.",
            Some(42),
        )),
        3 => status(phase(
            UpdatePhase::Installing,
            "Installing 0.6.0.",
            Some(47),
        )),
        _ => status(phase(
            UpdatePhase::Rebooting,
            "Restarting into 0.6.0.",
            None,
        )),
    });
    let r = d.run(&["update", "install"]);
    assert!(!r.ok && r.err.contains("--yes"), "{}", r.err);
    assert!(d.asked().is_empty());
    let r = d.run(&["update", "install", "--yes"]);
    assert!(r.ok, "{}", r.err);
    assert_eq!(
        r.out,
        "Asking the update server.\nInstalling 0.6.0. 40 %\nRestarting into 0.6.0.\n\
         See the result with `ruddictl update status` after the restart.\n"
    );
    assert_eq!(
        d.asked()[0],
        Command::UpdateInstall {
            bundle: None,
            allow_downgrade: false
        }
    );
}

#[test]
fn a_local_bundle_is_sent_with_its_whole_path() {
    let d = Device::sysd(|_, n| match n {
        0 => Outcome::Ok(Reply::Accepted),
        _ => status(phase(
            UpdatePhase::Idle,
            "This bundle is for ruddi-rpi2.",
            None,
        )),
    });
    let r = d.run(&["update", "install", "missing.raucb", "--yes"]);
    assert!(!r.ok && r.err.contains("missing.raucb"), "{}", r.err);
    let r = d.run(&["update", "install", "--allow-downgrade", "--yes"]);
    assert!(!r.ok, "only for a file");
    std::fs::write(d.dir.path().join("x.raucb"), "").unwrap();
    let r = d.run(&["update", "install", "x.raucb", "--allow-downgrade", "--yes"]);
    if d.dir.path().canonicalize().unwrap().starts_with("/tmp") {
        assert!(!r.ok && r.err.contains("/data"), "{}", r.err);
        assert!(d.asked().is_empty());
        return;
    }
    assert!(!r.ok);
    assert_eq!(r.out, "This bundle is for ruddi-rpi2.\n");
    let Command::UpdateInstall {
        bundle: Some(b),
        allow_downgrade: true,
    } = &d.asked()[0]
    else {
        panic!("{:?}", d.asked());
    };
    assert!(Path::new(b).is_absolute() && b.ends_with("/x.raucb"));
}

#[test]
fn slots_that_are_not_read_yet_are_no_alarm() {
    let d = Device::sysd(|_, _| status(UpdateStatusReport::default()));
    let r = d.run(&["update", "status"]);
    assert!(r.ok);
    assert!(r.out.contains("not read yet"), "{}", r.out);

    let d = Device::sysd(|_, _| {
        status(UpdateStatusReport {
            message: Some("This system has no system slots.".into()),
            ..UpdateStatusReport::default()
        })
    });
    let r = d.run(&["update", "status"]);
    assert!(
        r.out.contains("This system has no system slots."),
        "{}",
        r.out
    );
    assert!(!r.out.contains("not read yet"), "{}", r.out);
}

#[test]
fn check_and_status() {
    let full = UpdateStatusReport {
        configured: true,
        current: SlotInfo {
            slot: "B".into(),
            version: Some("0.5.0".into()),
            build: Some("20270101".into()),
            bootable: true,
        },
        other: Some(SlotInfo {
            slot: "A".into(),
            version: None,
            build: None,
            bootable: false,
        }),
        available: Some(AvailableRelease {
            version: "0.6.0".into(),
            security: true,
            summary: "Faster\x1b[2J start".into(),
            size_bytes: Some(50 << 20),
            ..AvailableRelease::default()
        }),
        last_check: Some(LastCheck {
            at: 1_798_400_460,
            ok: true,
            message: "ok".into(),
        }),
        history: vec![UpdateRecord {
            at: 1_798_400_460,
            version: "0.5.0".into(),
            from_version: "0.4.0".into(),
            outcome: UpdateOutcome::RolledBack,
            reason: Some("the DNS server did not answer".into()),
        }],
        ..UpdateStatusReport::default()
    };
    let answer = full.clone();
    let d = Device::sysd(move |c, _| match c {
        Command::UpdateCheck {} => Outcome::Ok(Reply::Accepted),
        _ => status(answer.clone()),
    });
    let r = d.run(&["update", "check"]);
    assert!(r.ok && r.out.contains("Release 0.6.0 is available."));
    let r = d.run(&["update", "status"]);
    assert!(r.ok);
    for line in [
        "Slot B:      0.5.0 (build 20270101), running",
        "Slot A:      release unknown, cannot be started",
        "Available:   0.6.0, security fix, 50 MiB",
        "             Faster[2J start",
        "Last check:  2026-12-27 19:41 UTC, ok",
        "  2026-12-27 19:41 UTC  0.4.0 -> 0.5.0: did not work, went back \
         (the DNS server did not answer)",
    ] {
        assert!(r.out.lines().any(|l| l == line), "{line}\n{}", r.out);
    }
    let r = d.run(&["--json", "update", "status"]);
    let Reply::UpdateStatus(s) = serde_json::from_str(&r.out).unwrap() else {
        panic!("{}", r.out);
    };
    assert_eq!(*s, full);
}

#[test]
fn refusals_fail() {
    let d = Device::sysd(|_, _| {
        Outcome::Error(ErrorReply::new(ErrorCode::Conflict, "an update is running"))
    });
    let r = d.run(&["update", "go-back", "--yes"]);
    assert!(!r.ok && r.out.is_empty());
    assert_eq!(r.err, "ruddictl: an update is running\n");
    let r = d.run(&["--json", "factory-reset", "--yes"]);
    assert!(!r.ok && r.out.contains("\"conflict\""), "{}", r.out);
    let r = d.run(&["factory-reset"]);
    assert!(!r.ok && r.err.contains("erases every setting"));
}

#[test]
fn config_goes_out_and_in_again() {
    const TEXT: &str = "version = 1\n[system]\nhostname = \"x\"\n";
    let d = Device::sysd(|c, _| {
        Outcome::Ok(match c {
            Command::GetConfig {} => Reply::Config(ConfigReply {
                text: TEXT.into(),
                generation: 7,
                source: ruddi_common::config::Source::Current,
                problems: vec![],
            }),
            _ => Reply::ConfigApplied {
                generation: 8,
                confirm_within_secs: None,
            },
        })
    });
    assert_eq!(d.run(&["config", "show"]).out, TEXT);
    let r = d.run(&["config", "export", "saved.toml"]);
    assert!(r.ok && r.out.contains("generation 7"), "{}", r.err);
    assert!(d.run(&["config", "import", "saved.toml"]).ok);
    let Some(Command::ApplyConfig { text, .. }) = d.asked().pop() else {
        panic!("{:?}", d.asked());
    };
    assert_eq!(text, TEXT);
}

#[test]
fn automatic_or_manual_updates() {
    let text = "# mine\n[system]\nhostname = \"pi\"\n\n[update]\nmode = \"install\"  # at night\n";
    let device = |text: &'static str| {
        Device::sysd(move |c, _| match c {
            Command::GetConfig {} => Outcome::Ok(Reply::Config(ConfigReply {
                text: text.into(),
                generation: 7,
                source: ruddi_common::config::Source::Current,
                problems: vec![],
            })),
            Command::ApplyConfig { .. } => Outcome::Ok(Reply::ConfigApplied {
                generation: 8,
                confirm_within_secs: None,
            }),
            _ => status(UpdateStatusReport::default()),
        })
    };
    let applied = |d: &Device| match d.asked().pop() {
        Some(Command::ApplyConfig {
            text,
            base_generation: Some(7),
            wifi_passphrase: None,
        }) => text,
        other => panic!("{other:?}"),
    };

    let d = device(text);
    let r = d.run(&["update", "mode"]);
    assert!(r.ok && r.out.starts_with("Automatic: "), "{}", r.out);
    let r = d.run(&["update", "mode", "manual"]);
    assert!(r.ok && r.out.starts_with("Manual: "), "{}{}", r.out, r.err);
    assert_eq!(applied(&d), text.replace("\"install\"", "\"check\""));

    // Also when the settings do not mention updates.
    let d = device("[system]\nhostname = \"pi\"\n");
    assert!(d.run(&["update", "mode", "off"]).ok);
    assert_eq!(
        applied(&d),
        "[system]\nhostname = \"pi\"\n\n[update]\nmode = \"off\"\n"
    );
    assert!(!d.run(&["update", "mode", "sometimes"]).ok);
}

#[test]
fn a_diagnostics_file() {
    let d = Device::sysd(|_, _| {
        Outcome::Ok(Reply::DiagnosticsBundle {
            text: "all fine\n".into(),
        })
    });
    assert_eq!(d.run(&["diag", "bundle"]).out, "all fine\n");
    assert!(d.run(&["diag", "bundle", "b.txt"]).ok);
    assert_eq!(
        std::fs::read_to_string(d.dir.path().join("b.txt")).unwrap(),
        "all fine\n"
    );
}

#[test]
fn dns_commands() {
    use dnsctl::{Explanation, LookupResult, Outcome as O, Pause, PauseState, Reply as R};
    let d = Device::dnsd(|c| {
        O::Ok(match c {
            dnsctl::Command::Pause { .. } => R::Paused(PauseState {
                global: Some(Pause {
                    until: Some(1),
                    remaining_secs: Some(300),
                }),
                groups: vec![],
            }),
            dnsctl::Command::Explain { name, .. } => R::Explained(Explanation {
                name: name.clone(),
                groups: vec!["default".into()],
                verdict: "blocked".into(),
                decided_by: Some("list ads".into()),
                matches: vec![],
            }),
            dnsctl::Command::Lookup { .. } => R::Looked(LookupResult {
                rcode: "NOERROR".into(),
                answers: vec!["example.com. 60 IN TXT \"\x1b[31mred\"".into()],
                via: "pipeline".into(),
                latency_ms: 3,
                ede: None,
            }),
            _ => {
                return O::Error(dnsctl::ErrorReply {
                    code: dnsctl::ErrorCode::Invalid,
                    message: "no such group".into(),
                });
            }
        })
    });
    let r = d.run(&["dns", "pause", "5m"]);
    assert_eq!(r.out, "Blocking is paused for everyone, for 5 min more.\n");
    assert!(!d.run(&["dns", "pause", "30d"]).ok, "at most a week");
    let r = d.run(&["dns", "explain", "ads.example.com", "--client", "192.0.2.4"]);
    assert_eq!(
        r.out,
        "ads.example.com is blocked by list ads.\nChecked for: default\n"
    );
    let r = d.run(&["dns", "lookup", "example.com", "txt"]);
    assert_eq!(
        r.out,
        "example.com. 60 IN TXT \"[31mred\"\nNOERROR from pipeline in 3 ms\n"
    );
    let r = d.run(&["dns", "resume", "--group", "kids"]);
    assert!(!r.ok && r.err == "ruddictl: no such group\n");
    let asked = d.dnsd.lock().unwrap().clone();
    assert_eq!(
        asked,
        [
            dnsctl::Command::Pause {
                group: None,
                secs: Some(300)
            },
            dnsctl::Command::Explain {
                name: "ads.example.com".into(),
                group: None,
                client: Some("192.0.2.4".parse().unwrap())
            },
            dnsctl::Command::Lookup {
                name: "example.com".into(),
                qtype: "TXT".into(),
                via: None
            },
            dnsctl::Command::Resume {
                group: Some("kids".into())
            },
        ]
    );
}
