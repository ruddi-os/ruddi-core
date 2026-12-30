//! What a person gets after signing in: root's shell. Over SSH this program
//! is the shell of the accounts (see [`crate::users`]), so that nothing
//! starts before the two-factor code was right.

use std::ffi::OsString;
use std::io::{self, IsTerminal as _};
use std::net::IpAddr;
use std::os::unix::process::CommandExt as _;
use std::process::Command;
use std::time::Duration;

use crate::gate::{Gate, Refusal};
use crate::{Paths, tty};

const SHELL: &str = "/bin/sh";
const HOME: &str = "/root";
const PATH: &str = "/usr/bin:/usr/sbin";
/// Wrong codes before starting again with the password.
const CODES: usize = 3;
const CODE_LIMIT: Duration = Duration::from_secs(120);

/// Becomes root's shell, or one command in it. Returns only if that fails.
pub fn shell(name: &str, command: Option<OsString>) -> io::Error {
    let mut sh = Command::new(SHELL);
    match command {
        Some(c) => sh.arg("-c").arg(c),
        // A login shell reads /etc/profile.
        None => sh.arg0("-sh"),
    };
    // Not this program: an editor that opens a shell would ask for a code.
    sh.env("SHELL", SHELL)
        .env("HOME", HOME)
        .env("PATH", PATH)
        .env("USER", name)
        .env("LOGNAME", name);
    if std::env::set_current_dir(HOME).is_err() {
        let _ = std::env::set_current_dir("/");
    }
    sh.exec()
}

/// Asks for the two-factor code. False: start again.
pub fn ask_code(gate: &Gate<'_>, name: &str) -> io::Result<bool> {
    tty::say("Two-factor sign-in: enter the code from your app, or a recovery code.");
    for _ in 0..CODES {
        let Some(code) = tty::ask("Code: ", true, CODE_LIMIT)? else {
            return Ok(false);
        };
        match gate.code(name, &code) {
            Ok(_) => return Ok(true),
            Err(Refusal::Wrong) => {
                tty::say(&Refusal::Wrong.to_string());
                if !ruddi_sys::clock_status().is_ok_and(|c| c.synced) {
                    tty::say("The clock of this device is not set: use a recovery code.");
                }
            }
            Err(e) => {
                tty::say(&e.to_string());
                return Ok(false);
            }
        }
    }
    Ok(false)
}

/// The address in `SSH_CONNECTION`: "192.168.1.5 50123 192.168.1.2 22".
fn peer() -> Option<IpAddr> {
    let text = std::env::var("SSH_CONNECTION").ok()?;
    // A link-local address comes with its interface: fe80::1%eth0.
    text.split([' ', '%']).next()?.parse().ok()
}

/// Started by the SSH server, after the password or a key was right.
pub fn over_ssh(paths: &Paths, command: Option<OsString>) -> io::Result<()> {
    let name = std::env::var("LOGNAME").unwrap_or_default();
    let refused = |r: Refusal| io::Error::other(r.to_string());
    let peer = peer().ok_or_else(|| io::Error::other("this is only for SSH"))?;
    let gate = Gate::new(paths, peer);
    if gate.needs_code(&name).map_err(refused)? {
        // Without a terminal the input belongs to the command.
        if !io::stdin().is_terminal() {
            return Err(io::Error::other(
                "this account has two-factor sign-in: use ssh -t, or a key and the user root",
            ));
        }
        if !ask_code(&gate, &name)? {
            return Err(io::Error::other("not signed in"));
        }
    }
    Err(shell(&name, command))
}
