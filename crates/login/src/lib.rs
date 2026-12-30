//! `ruddi-login`: administrators sign in on the device's own screen and over
//! SSH with the user name, the password and the two-factor code of the web
//! interface. Design and rules: `docs/login.md`.
//!
//! It works without `ruddi-apid` running, because this is where somebody
//! goes when the web interface does not answer.

pub mod console;
pub mod gate;
pub mod journal;
pub mod pam;
pub mod session;
pub mod tty;
pub mod users;

use std::path::PathBuf;

use ruddi_common::paths;

/// Where things are; tests point them elsewhere.
#[derive(Debug, Clone)]
pub struct Paths {
    /// `/data/api`: the accounts.
    pub api_dir: PathBuf,
    /// `/data/ssh`: what sysd says about SSH.
    pub ssh_dir: PathBuf,
    /// Wrong tries, in RAM.
    pub run_dir: PathBuf,
    /// Names for the SSH server, read by nss-systemd.
    pub userdb_dir: PathBuf,
    pub passwd: PathBuf,
    pub shadow: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        let data = PathBuf::from(paths::DATA_DIR);
        Self {
            api_dir: data.join(paths::API_SUBDIR),
            ssh_dir: data.join(paths::SSH_SUBDIR),
            run_dir: "/run/ruddi-login".into(),
            userdb_dir: "/run/userdb".into(),
            passwd: "/etc/passwd".into(),
            shadow: "/etc/shadow".into(),
        }
    }
}

impl Paths {
    /// A user of the system itself, such as root.
    pub fn is_system_user(&self, name: &str) -> bool {
        std::fs::read_to_string(&self.passwd)
            .is_ok_and(|text| ruddi_common::passwd::uid_of(&text, name).is_some())
    }

    /// Whether SSH takes passwords now.
    pub fn ssh_takes_passwords(&self) -> bool {
        [paths::SSH_ENABLED_FILE, paths::SSH_PASSWORD_FILE]
            .iter()
            .all(|f| self.ssh_dir.join(f).exists())
    }
}
