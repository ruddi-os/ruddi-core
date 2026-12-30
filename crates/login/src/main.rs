//! `ruddi-login` entry point. Which part runs is decided by who starts it:
//!
//! - `ruddi-login console [--] [NAME]`: `agetty`, on the screen
//! - `ruddi-login pam`: `pam_exec`, to check a password for the SSH server
//! - `ruddi-login users`: `ruddi-ssh.service`, to write the user records
//! - `ruddi-login [-c COMMAND]`: the SSH server, as the shell of an account

use std::process::ExitCode;

use ruddi_login::{Paths, console, pam, session, users};

fn main() -> ExitCode {
    let paths = Paths::default();
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    let done = match first.as_ref().and_then(|a| a.to_str()) {
        Some("console") => {
            let name = args.find(|a| a != "--").and_then(|n| n.into_string().ok());
            console::run(&paths, name)
        }
        Some("pam") => {
            let var = |name: &str| std::env::var(name).unwrap_or_default();
            return if pam::check(&paths, &var("PAM_USER"), &var("PAM_RHOST")) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        Some("users") => users::sync(&paths),
        Some("-c") if args.len() == 1 => session::over_ssh(&paths, args.next()),
        None if first.is_none() => session::over_ssh(&paths, None),
        _ => {
            eprintln!("usage: ruddi-login console [--] [NAME] | pam | users | [-c COMMAND]");
            return ExitCode::from(2);
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ruddi-login: {e}");
            ExitCode::FAILURE
        }
    }
}
