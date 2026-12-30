//! The first admin from the card: `ruddi-sysd` reads the owner's
//! `provision.toml` at the first boot and leaves the account here.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ruddi_common::{fsutil, password};
use serde::Deserialize;

use crate::accounts::{self, AccountError, Accounts};
use crate::api::setup::setup_done;
use crate::state::App;

pub const FILE: &str = "provision.json";
const MAX_BYTES: u64 = 4096;

#[derive(Deserialize)]
struct Provision {
    format: u32,
    username: String,
    password_hash: String,
}

/// Makes the account if the device has none yet. The file is removed when
/// it was used, or never can be.
fn take(accounts: &Accounts, dir: &Path) {
    let path = dir.join(FILE);
    let bytes = match fsutil::read_limited(&path, MAX_BYTES) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return,
        Err(e) => return tracing::error!(file = %path.display(), "{e}"),
    };
    match serde_json::from_slice::<Provision>(&bytes) {
        Ok(p)
            if p.format == 1
                && accounts::is_user_name(&p.username)
                && password::is_hash(&p.password_hash) =>
        {
            match accounts.update(|f| f.claim(&p.username, p.password_hash)) {
                Ok(u) => tracing::info!(user = %u.name, "first admin made from provision.toml"),
                Err(AccountError::Claimed) => {
                    tracing::warn!("provision.toml names an admin, but the device has one");
                }
                // Try again at the next start.
                Err(e) => return tracing::error!("first admin: {e}"),
            }
        }
        _ => tracing::error!(file = %path.display(), "not a usable account"),
    }
    if let Err(e) = std::fs::remove_file(&path) {
        tracing::warn!(file = %path.display(), "{e}");
    }
}

/// Runs once at start. Also tells `sysd` that the device has an admin, in
/// case it did not hear it when that happened.
pub async fn at_start(app: Arc<App>, dir: PathBuf) {
    let taken = {
        let app = Arc::clone(&app);
        tokio::task::spawn_blocking(move || take(&app.accounts, &dir)).await
    };
    if taken.is_err() || !app.accounts.is_claimed().unwrap_or(false) {
        return;
    }
    for _ in 0..5 {
        if setup_done(&app).await {
            return;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_admin_comes_once() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = Accounts::open(dir.path());
        let hash = password::hash("correct horse battery").unwrap();
        let file = dir.path().join(FILE);
        let write = |name: &str, hash: &str| {
            let v = serde_json::json!({ "format": 1, "username": name, "password_hash": hash });
            std::fs::write(&file, v.to_string()).unwrap();
        };
        take(&accounts, dir.path());
        write("jo", "plain text");
        take(&accounts, dir.path());
        assert!(!file.exists() && !accounts.is_claimed().unwrap());
        write("jo", &hash);
        take(&accounts, dir.path());
        assert!(!file.exists() && accounts.user("jo").unwrap().is_some());
        write("eve", &hash);
        take(&accounts, dir.path());
        assert!(!file.exists() && accounts.user("eve").unwrap().is_none());
    }
}
