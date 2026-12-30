//! Sign-ins against a real accounts file, and the records for the SSH server.

#![allow(clippy::unwrap_used)]

use std::net::IpAddr;
use std::os::unix::fs::MetadataExt as _;

use ruddi_apid::accounts::{ACCOUNTS_FILE, Accounts, Role, Totp};
use ruddi_apid::{clock, crypto, totp};
use ruddi_common::password;
use ruddi_login::gate::{CONSOLE, Gate, Passed, Refusal};
use ruddi_login::{Paths, users};

const PASSWORD: &str = "correct horse battery";
const RECOVERY: &str = "K7QM-2XRA-9TDP-4WNE";

struct Device {
    dir: tempfile::TempDir,
    paths: Paths,
}

fn device() -> Device {
    let dir = tempfile::tempdir().unwrap();
    let at = |p: &str| dir.path().join(p);
    for d in ["api", "ssh"] {
        std::fs::create_dir(at(d)).unwrap();
    }
    std::fs::write(at("passwd"), "root:x:0:0:root:/root:/bin/sh\n").unwrap();
    let paths = Paths {
        api_dir: at("api"),
        ssh_dir: at("ssh"),
        run_dir: at("run/login"),
        userdb_dir: at("run/userdb"),
        passwd: at("passwd"),
        shadow: at("shadow"),
    };
    Device { dir, paths }
}

impl Device {
    fn accounts(&self) -> Accounts {
        Accounts::open(&self.paths.api_dir)
    }

    fn gate(&self, from: &str) -> Gate<'_> {
        Gate::new(&self.paths, from.parse::<IpAddr>().unwrap())
    }

    fn claim(&self) {
        let hash = password::hash(PASSWORD).unwrap();
        self.accounts().update(|f| f.claim("anna", hash)).unwrap();
    }

    fn two_factor(&self) -> String {
        let secret = totp::new_secret().unwrap();
        let factor = Totp {
            secret: secret.clone(),
            last_step: 0,
            recovery: vec![crypto::fingerprint(&totp::normal_recovery_code(RECOVERY))],
        };
        self.accounts()
            .update(|f| {
                f.user_mut("anna")?.totp = Some(factor);
                Ok(())
            })
            .unwrap();
        secret
    }

    fn ssh(&self, files: &[&str]) {
        for f in ["enabled", "password"] {
            let path = self.paths.ssh_dir.join(f);
            if files.contains(&f) {
                std::fs::write(path, "").unwrap();
            } else {
                let _ = std::fs::remove_file(path);
            }
        }
        users::sync(&self.paths).unwrap();
    }

    fn records(&self) -> Vec<String> {
        let mut all: Vec<String> = std::fs::read_dir(&self.paths.userdb_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        all.sort();
        all
    }
}

#[test]
fn administrators_sign_in_with_their_password() {
    let d = device();
    let gate = d.gate("192.168.1.5");
    assert_eq!(gate.password("anna", PASSWORD), Err(Refusal::NotSetUp));
    d.claim();
    let hash = password::hash(PASSWORD).unwrap();
    d.accounts()
        .update(|f| f.add_user("ben", Role::ReadOnly, hash))
        .unwrap();
    d.accounts()
        .update(|f| {
            f.user_mut("anna")?.last_sign_in = None;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        gate.password("anna", "Correct horse battery"),
        Err(Refusal::Wrong)
    );
    assert_eq!(gate.password("eve", PASSWORD), Err(Refusal::Wrong));
    assert_eq!(
        d.accounts().user("anna").unwrap().unwrap().last_sign_in,
        None
    );
    assert_eq!(gate.password("anna", PASSWORD), Ok(Passed::Complete));
    assert!(
        d.accounts()
            .user("anna")
            .unwrap()
            .unwrap()
            .last_sign_in
            .is_some()
    );
    // Only who has the right password hears about the role.
    assert_eq!(gate.password("ben", "wrong"), Err(Refusal::Wrong));
    assert_eq!(gate.password("ben", PASSWORD), Err(Refusal::NotAdmin));
    assert_eq!(gate.needs_code("ben"), Err(Refusal::NotAdmin));
    assert_eq!(gate.needs_code("eve"), Err(Refusal::Wrong));
    assert_eq!(gate.needs_code("anna"), Ok(false));
}

#[test]
fn wrong_tries_count_in_every_process() {
    let d = device();
    d.claim();
    for _ in 0..5 {
        assert_eq!(
            d.gate("192.168.1.5").password("anna", "wrong"),
            Err(Refusal::Wrong)
        );
    }
    // Also the right password has to wait, but not from somewhere else.
    let Err(Refusal::Wait(secs)) = d.gate("192.168.1.5").password("anna", PASSWORD) else {
        panic!("no wait");
    };
    assert!((25..=30).contains(&secs), "{secs}");
    // The same device, as an IPv6 socket names it.
    let mapped = d.gate("::ffff:192.168.1.5").password("anna", PASSWORD);
    assert!(matches!(mapped, Err(Refusal::Wait(_))));
    assert_eq!(
        d.gate("192.168.1.6").password("anna", PASSWORD),
        Ok(Passed::Complete)
    );
    let console = Gate::new(&d.paths, CONSOLE);
    assert_eq!(console.password("anna", PASSWORD), Ok(Passed::Complete));
    let mode = std::fs::metadata(&d.paths.run_dir).unwrap().mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn many_at_once_are_checked_one_by_one() {
    let d = device();
    d.claim();
    let refusals: Vec<_> = std::thread::scope(|s| {
        let all: Vec<_> = (0..12)
            .map(|_| s.spawn(|| d.gate("192.168.1.5").password("anna", "wrong")))
            .collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    });
    let count = |what: fn(&Refusal) -> bool| {
        refusals
            .iter()
            .filter(|r| r.as_ref().is_err_and(what))
            .count()
    };
    let wrong = count(|r| *r == Refusal::Wrong);
    let wait = count(|r| matches!(r, Refusal::Wait(_)));
    // On a slow machine some do not get their turn in time.
    let busy = count(|r| *r == Refusal::Busy);
    assert_eq!(wrong + wait + busy, 12, "{refusals:?}");
    // Not one more than the five that are free.
    assert!(wrong == 5 || (wrong < 5 && busy > 0), "{refusals:?}");
}

#[test]
fn two_factor_codes_work_once() {
    let d = device();
    d.claim();
    let secret = d.two_factor();
    let gate = d.gate("192.168.1.5");
    assert_eq!(gate.password("anna", PASSWORD), Ok(Passed::NeedsCode));
    assert_eq!(gate.needs_code("anna"), Ok(true));
    let code = totp::code(&secret, clock::now());
    let typed = format!("{} {}", &code[..3], &code[3..]);
    assert_eq!(gate.code("anna", ""), Err(Refusal::Wrong));
    assert_eq!(gate.code("anna", &typed), Ok(Passed::Complete));
    assert_eq!(gate.code("anna", &code), Err(Refusal::Wrong), "used");
    assert_eq!(
        gate.code("anna", &RECOVERY.to_lowercase()),
        Ok(Passed::Complete)
    );
    assert_eq!(gate.code("anna", RECOVERY), Err(Refusal::Wrong), "used");
    // Guessing codes makes one wait like guessing passwords.
    for _ in 0..4 {
        assert_eq!(gate.code("anna", "000"), Err(Refusal::Wrong));
    }
    assert!(matches!(gate.code("anna", "000"), Err(Refusal::Wait(_))));
}

#[test]
fn damaged_accounts_let_nobody_in() {
    let d = device();
    d.claim();
    let file = d.paths.api_dir.join(ACCOUNTS_FILE);
    std::fs::write(&file, "{").unwrap();
    let _ = std::fs::remove_file(file.with_extension("json.prev"));
    d.ssh(&[]);
    assert_eq!(
        d.gate("192.168.1.5").password("anna", PASSWORD),
        Err(Refusal::Broken)
    );
    for f in ["enabled", "password"] {
        std::fs::write(d.paths.ssh_dir.join(f), "").unwrap();
    }
    assert!(users::sync(&d.paths).is_err());
    assert_eq!(d.records(), [""; 0]);
}

#[test]
fn the_accounts_stay_the_daemons() {
    let d = device();
    if !rustix::process::geteuid().is_root() {
        return;
    }
    std::os::unix::fs::chown(&d.paths.api_dir, Some(12345), Some(12345)).unwrap();
    // Made by root here, by the daemon on a device.
    d.claim();
    for e in std::fs::read_dir(&d.paths.api_dir).unwrap() {
        std::os::unix::fs::chown(e.unwrap().path(), Some(12345), Some(12345)).unwrap();
    }
    std::fs::set_permissions(
        d.dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    assert_eq!(
        d.gate("192.168.1.5").password("anna", PASSWORD),
        Ok(Passed::Complete)
    );
    for e in std::fs::read_dir(&d.paths.api_dir).unwrap() {
        let m = e.unwrap().metadata().unwrap();
        assert_eq!((m.uid(), m.gid()), (12345, 12345));
    }
    // The shell comes after this, and it is root's.
    assert!(rustix::process::geteuid().is_root());
    let run = std::fs::metadata(d.paths.run_dir.join("tries.json")).unwrap();
    assert_eq!((run.uid(), run.mode() & 0o777), (0, 0o600));
}

#[test]
fn the_ssh_server_knows_the_administrators_while_it_takes_passwords() {
    let d = device();
    d.claim();
    let add = |name: &str, role| {
        d.accounts()
            .update(|f| f.add_user(name, role, "h".into()))
            .unwrap();
    };
    add("carl.b", Role::Admin);
    add("ben", Role::ReadOnly);
    // Already a user of the system.
    add("root", Role::Admin);
    std::fs::create_dir_all(&d.paths.userdb_dir).unwrap();
    std::fs::write(
        d.paths.userdb_dir.join("other.user"),
        "{\"userName\":\"other\"}",
    )
    .unwrap();

    d.ssh(&["enabled"]);
    assert_eq!(d.records(), ["other.user"]);
    d.ssh(&["enabled", "password"]);
    assert_eq!(d.records(), ["anna.user", "carl.b.user", "other.user"]);
    let text = std::fs::read_to_string(d.paths.userdb_dir.join("carl.b.user")).unwrap();
    assert!(text.contains("\"userName\":\"carl.b\"") && text.contains("/usr/bin/ruddi-login"));

    d.accounts()
        .update(|f| f.set_role("carl.b", Role::ReadOnly))
        .unwrap();
    d.ssh(&["enabled", "password"]);
    assert_eq!(d.records(), ["anna.user", "other.user"]);
    d.ssh(&["enabled"]);
    assert_eq!(d.records(), ["other.user"]);
}
