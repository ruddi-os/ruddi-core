//! Checks names, passwords and codes against `/data/api/accounts.json`.
//!
//! Every sign-in is a new process, so two things live in `/run/ruddi-login`:
//! the wrong tries, and a lock. With the lock only one password is checked
//! at a time: a hash takes 19 MiB, and thirty at once would leave a Pi 1
//! without memory for DNS.

use std::fs::{DirBuilder, File};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::time::{Duration, Instant};

use ruddi_apid::accounts::{AccountError, Accounts, Role, Totp, User};
use ruddi_apid::throttle::{Tries, uptime};
use ruddi_apid::{accounts, clock, crypto, totp};
use ruddi_common::{fsutil, password};
use rustix::fs::FlockOperation;

use crate::{Paths, journal};

/// The keyboard of the device, as a source of tries.
pub const CONSOLE: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

const TRIES_FILE: &str = "tries.json";
const LOCK_FILE: &str = "lock";
const MAX_TRIES_BYTES: u64 = 1024 * 1024;
/// Longest a sign-in waits for others.
const LOCK_WAIT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The name, the password or the code.
    Wrong,
    /// Too many wrong tries: seconds to wait.
    Wait(u32),
    /// Everything was right, but the account may only look at things.
    NotAdmin,
    /// No administrator exists yet.
    NotSetUp,
    /// Others are signing in.
    Busy,
    /// The accounts cannot be read.
    Broken,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Wrong => f.write_str("That is not right. Try again."),
            Self::Wait(1) => f.write_str("Too many wrong tries. Wait 1 second."),
            Self::Wait(s) => write!(f, "Too many wrong tries. Wait {s} seconds."),
            Self::NotAdmin => f.write_str("Only administrators can sign in here."),
            Self::NotSetUp => f.write_str(
                "This device is not set up yet. Create the administrator in the web interface first.",
            ),
            Self::Busy => f.write_str("Too many sign-ins at once. Try again."),
            Self::Broken => f.write_str("The accounts cannot be read. See the web interface."),
        }
    }
}

/// The password was right.
#[derive(Debug, PartialEq, Eq)]
pub enum Passed {
    /// Nothing more is needed.
    Complete,
    /// The account has two-factor sign-in on.
    NeedsCode,
}

pub struct Gate<'a> {
    paths: &'a Paths,
    source: IpAddr,
}

/// Holds the lock while it lives.
struct Turn {
    _lock: File,
    file: std::path::PathBuf,
    tries: Tries,
}

impl Turn {
    fn store(&self) {
        let done = serde_json::to_vec(&self.tries)
            .map_err(io::Error::other)
            .and_then(|b| fsutil::write_atomic(&self.file, &b, 0o600));
        if let Err(e) = done {
            journal::warning(&format!("wrong tries are not counted: {e}"));
        }
    }
}

impl From<AccountError> for Refusal {
    fn from(e: AccountError) -> Self {
        match e {
            // Deleted or changed in this moment.
            AccountError::NotFound => Self::Wrong,
            e => {
                journal::warning(&e.to_string());
                Self::Broken
            }
        }
    }
}

impl<'a> Gate<'a> {
    pub fn new(paths: &'a Paths, source: IpAddr) -> Self {
        Self {
            paths,
            source: source.to_canonical(),
        }
    }

    /// Waits until nobody else is being checked.
    fn turn(&self) -> Result<Turn, Refusal> {
        let dir = &self.paths.run_dir;
        let lock = DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .and_then(|()| {
                File::options()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .mode(0o600)
                    .open(dir.join(LOCK_FILE))
            })
            .map_err(|e| {
                journal::warning(&format!("{}: {e}", dir.display()));
                Refusal::Busy
            })?;
        let end = Instant::now() + LOCK_WAIT;
        while rustix::fs::flock(&lock, FlockOperation::NonBlockingLockExclusive).is_err() {
            if Instant::now() >= end {
                return Err(Refusal::Busy);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let file = dir.join(TRIES_FILE);
        let tries = fsutil::read_limited(&file, MAX_TRIES_BYTES)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Ok(Turn {
            _lock: lock,
            file,
            tries,
        })
    }

    /// Runs `f` as the owner of the accounts, on a thread that gives way to
    /// everything else. This process itself stays root.
    fn with_accounts<T: Send>(
        &self,
        f: impl FnOnce(&Accounts) -> Result<T, Refusal> + Send,
    ) -> Result<T, Refusal> {
        std::thread::scope(|s| {
            s.spawn(|| {
                let _ = rustix::process::setpriority_process(Some(rustix::thread::gettid()), 10);
                let dir = &self.paths.api_dir;
                accounts::become_owner(dir).map_err(|e| {
                    journal::warning(&format!("{}: {e}", dir.display()));
                    Refusal::Broken
                })?;
                f(&Accounts::attach(dir))
            })
            .join()
            .unwrap_or(Err(Refusal::Broken))
        })
    }

    /// The first step.
    pub fn password(&self, name: &str, given: &str) -> Result<Passed, Refusal> {
        let mut turn = self.turn()?;
        turn.tries
            .check(self.source, name, uptime())
            .map_err(Refusal::Wait)?;
        let checked = self.with_accounts(|all| {
            if !all.is_claimed()? {
                return Err(Refusal::NotSetUp);
            }
            let user = all.user(name)?;
            let hash = user.as_ref().map_or(password::NOBODY, |u| &u.password_hash);
            let right = password::verify(given, hash);
            let user = user.filter(|_| right).ok_or(Refusal::Wrong)?;
            if user.role != Role::Admin {
                return Err(Refusal::NotAdmin);
            }
            if user.totp.is_some() {
                return Ok(Passed::NeedsCode);
            }
            signed_in(all, &user, |_| true)?;
            Ok(Passed::Complete)
        });
        self.note(&mut turn, name, checked)
    }

    /// Whether this user has two-factor sign-in on. Everybody else than an
    /// administrator is refused.
    pub fn needs_code(&self, name: &str) -> Result<bool, Refusal> {
        self.with_accounts(|all| match all.user(name)? {
            Some(u) if u.role == Role::Admin => Ok(u.totp.is_some()),
            Some(_) => Err(Refusal::NotAdmin),
            None => Err(Refusal::Wrong),
        })
    }

    /// The second step: a code from the app, or a recovery code.
    pub fn code(&self, name: &str, given: &str) -> Result<Passed, Refusal> {
        let mut turn = self.turn()?;
        turn.tries
            .check(self.source, name, uptime())
            .map_err(Refusal::Wait)?;
        let checked = self.with_accounts(|all| {
            let user = all.user(name)?.ok_or(Refusal::Wrong)?;
            if user.role != Role::Admin {
                return Err(Refusal::NotAdmin);
            }
            signed_in(all, &user, |u| {
                u.totp.as_mut().is_none_or(|t| use_code(t, given))
            })?;
            Ok(Passed::Complete)
        });
        self.note(&mut turn, name, checked)
    }

    /// Counts and logs what came of a try.
    fn note(
        &self,
        turn: &mut Turn,
        name: &str,
        checked: Result<Passed, Refusal>,
    ) -> Result<Passed, Refusal> {
        let from = self.from();
        match &checked {
            Ok(Passed::Complete) => {
                turn.tries.succeeded(self.source, name);
                turn.store();
                journal::info(&format!("{name} signed in {from}"));
            }
            Ok(Passed::NeedsCode) => {}
            Err(Refusal::Wrong) => {
                turn.tries.failed(self.source, name, uptime());
                turn.store();
                // Not the name: it is a password more often than one thinks.
                journal::warning(&format!("wrong name, password or code {from}"));
            }
            Err(Refusal::NotAdmin) => {
                journal::warning(&format!("{name} is not an administrator, refused {from}"));
            }
            Err(_) => {}
        }
        checked
    }

    fn from(&self) -> String {
        if self.source == CONSOLE {
            "on the screen".to_owned()
        } else {
            format!("from {}", self.source)
        }
    }
}

/// Stores a sign-in and whatever `take` used up, in one step, so that a code
/// is good once. Refused if the account changed since it was read.
fn signed_in(
    all: &Accounts,
    user: &User,
    take: impl FnOnce(&mut User) -> bool,
) -> Result<(), Refusal> {
    let right = all.update(|f| {
        let now = f.user_mut(&user.name)?;
        if now.epoch != user.epoch {
            return Err(AccountError::NotFound);
        }
        let right = take(now);
        if right {
            now.last_sign_in = Some(clock::now());
        }
        Ok(right)
    });
    match right {
        Ok(true) => Ok(()),
        Ok(false) => Err(Refusal::Wrong),
        Err(e) => Err(e.into()),
    }
}

/// True if the code is right. It is used up then.
fn use_code(factor: &mut Totp, given: &str) -> bool {
    let digits: String = given.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(step) = totp::check(&factor.secret, &digits, clock::now(), factor.last_step) {
        factor.last_step = factor.last_step.max(step);
        return true;
    }
    let hash = crypto::fingerprint(&totp::normal_recovery_code(given));
    let before = factor.recovery.len();
    factor.recovery.retain(|h| *h != hash);
    factor.recovery.len() < before
}
