//! Accounts of the web interface. `ruddi-apid account` owns the file: it
//! locks it, checks passwords and ends the account's sessions.

use std::io::ErrorKind;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};

use anyhow::{Result, bail};

pub(crate) const API_PROGRAM: &str = "/usr/bin/ruddi-apid";

/// Runs `ruddi-apid account ...` in place of this process, so that it can
/// ask for the password on the terminal. Returns only if that fails.
pub(crate) fn run(args: &[&str]) -> Result<ExitCode> {
    let e = Command::new(API_PROGRAM).arg("account").args(args).exec();
    if e.kind() == ErrorKind::NotFound {
        bail!("this system has no web interface ({API_PROGRAM} is missing)");
    }
    bail!("starting {API_PROGRAM}: {e}")
}
