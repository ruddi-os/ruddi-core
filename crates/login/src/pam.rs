//! Checks a password for the SSH server. PAM's `pam_exec` starts this with
//! the password on standard input and the rest in the environment. What it
//! prints is shown to the person before the next try.

use std::io::Read as _;
use std::net::IpAddr;

use ruddi_common::password::MAX_BYTES;

use crate::gate::{Gate, Passed, Refusal};
use crate::{Paths, journal};

/// The name with an address that the server saw, never one from a name
/// service.
fn source(host: &str) -> Option<IpAddr> {
    host.split('%').next()?.parse().ok()
}

fn read_password() -> Option<String> {
    let mut bytes = Vec::new();
    let max = u64::try_from(MAX_BYTES).unwrap_or(256) + 2;
    std::io::stdin().take(max).read_to_end(&mut bytes).ok()?;
    if bytes.last() == Some(&0) {
        bytes.pop();
    }
    String::from_utf8(bytes).ok()
}

/// True lets the person in: to the shell of [`crate::session`], which asks
/// for the two-factor code.
pub fn check(paths: &Paths, name: &str, host: &str) -> bool {
    let Some(source) = source(host) else {
        journal::warning(&format!("no address in {host:?}, refused"));
        return false;
    };
    // The server does not ask for passwords then; this is the second lock.
    if !paths.ssh_takes_passwords() {
        return false;
    }
    let Some(given) = read_password() else {
        return false;
    };
    match Gate::new(paths, source).password(name, &given) {
        Ok(Passed::Complete) => true,
        // A user of the system has the system's shell, which asks nothing.
        Ok(Passed::NeedsCode) if paths.is_system_user(name) => {
            journal::warning(&format!("{name} has two-factor sign-in, refused over SSH"));
            println!("The account {name} cannot use two-factor sign-in over SSH. Use another one.");
            false
        }
        Ok(Passed::NeedsCode) => true,
        // Nothing about names and passwords; the client says it already.
        Err(Refusal::Wrong) => false,
        Err(e) => {
            println!("{e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(source("192.168.1.5"), "192.168.1.5".parse().ok());
        assert_eq!(source("fe80::1%eth0"), "fe80::1".parse().ok());
        assert_eq!(source("laptop.lan"), None);
        assert_eq!(source(""), None);
    }
}
