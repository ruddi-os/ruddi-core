//! `ruddi-apid account ...`: the way back in for an owner who lost a
//! password or a phone. Needs root on the device's console.

use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use clap::Subcommand;
use data_encoding::BASE32_NOPAD;
use ruddi_common::password;

use crate::accounts::{self, Accounts, Role};
use crate::crypto;

#[derive(Debug, Clone, Subcommand)]
pub enum Account {
    /// Show all accounts.
    List,
    /// Set a new password, or make the first admin on a new device.
    SetPassword {
        name: String,
        /// Read the password from standard input (one line). Without this,
        /// a random one is made and shown.
        #[arg(long)]
        stdin: bool,
    },
    /// Turn off two-factor sign-in, for example after a lost phone.
    #[command(name = "disable-2fa")]
    Disable2fa { name: String },
}

/// Random, and without letters that keyboard layouts move around.
fn new_password() -> Result<String> {
    let text = BASE32_NOPAD
        .encode(&crypto::random::<20>()?)
        .to_lowercase()
        .replace(['y', 'z'], "8");
    let groups: Vec<String> = text
        .chars()
        .collect::<Vec<_>>()
        .chunks(4)
        .take(5)
        .map(|c| c.iter().collect())
        .collect();
    Ok(groups.join("-"))
}

pub fn run(dir: &Path, command: Account) -> Result<()> {
    // Only this thread exists yet, so this is the whole process.
    accounts::become_owner(dir).with_context(|| dir.display().to_string())?;
    let accounts = Accounts::attach(dir);
    match command {
        Account::List => {
            for u in accounts.read(|f| f.users.clone())? {
                let role = match u.role {
                    Role::Admin => "admin",
                    Role::ReadOnly => "read-only",
                };
                let two_factor = if u.totp.is_some() { "two-factor" } else { "-" };
                println!("{}\t{role}\t{two_factor}", u.name);
            }
        }
        Account::SetPassword { name, stdin } => {
            ensure!(accounts::is_user_name(&name), "{name:?} is not a user name");
            if let Some(aside) = accounts.set_aside_damaged()? {
                eprintln!(
                    "The accounts file was damaged and is now {}. Starting a new one.",
                    aside.display()
                );
            }
            let is_claimed = accounts.is_claimed()?;
            if is_claimed && accounts.user(&name)?.is_none() {
                bail!("there is no user {name:?}; `account list` shows all");
            }
            let new = if stdin {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                line.trim_end_matches(['\r', '\n']).to_owned()
            } else {
                new_password()?
            };
            if let Err(e) = password::check_new(&new) {
                bail!("the password {e}");
            }
            let hash = password::hash(&new).map_err(anyhow::Error::msg)?;
            accounts.update(|f| {
                if is_claimed {
                    f.set_password(&name, hash).map(|_| ())
                } else {
                    f.claim(&name, hash).map(|_| ())
                }
            })?;
            if stdin {
                println!("The password of {name} is changed.");
            } else {
                println!("New password of {name}: {new}");
                println!("Sign in with it and choose your own on the account page.");
            }
        }
        Account::Disable2fa { name } => {
            let epoch = accounts::new_epoch()?;
            accounts.update(|f| {
                let u = f.user_mut(&name)?;
                u.totp = None;
                u.epoch = epoch;
                Ok(())
            })?;
            println!("{name} now signs in with the password alone.");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_way_back_in() {
        let dir = tempfile::tempdir().unwrap();
        let set = |name: &str| {
            run(
                dir.path(),
                Account::SetPassword {
                    name: name.into(),
                    stdin: false,
                },
            )
        };
        set("jo").unwrap();
        let accounts = Accounts::open(dir.path());
        let first = accounts.user("jo").unwrap().unwrap();
        assert_eq!(first.role, Role::Admin);
        assert!(set("ann").is_err(), "no such user");
        assert!(set("Not A Name").is_err());
        set("jo").unwrap();
        let second = accounts.user("jo").unwrap().unwrap();
        assert!(second.password_hash != first.password_hash && second.epoch != first.epoch);
        std::fs::write(dir.path().join("accounts.json"), "{").unwrap();
        std::fs::write(dir.path().join("accounts.json.prev"), "{").unwrap();
        assert!(run(dir.path(), Account::List).is_err());
        set("ann").unwrap();
        assert!(accounts.user("ann").unwrap().is_some());
        run(dir.path(), Account::Disable2fa { name: "ann".into() }).unwrap();
        assert!(run(dir.path(), Account::Disable2fa { name: "jo".into() }).is_err());
    }

    #[test]
    fn new_passwords_are_long_enough() {
        let p = new_password().unwrap();
        assert_eq!(p.len(), 24);
        assert!(password::check_new(&p).is_ok());
        assert_ne!(p, new_password().unwrap());
    }
}
