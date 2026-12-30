//! Tells the system the names of the administrators, so that the SSH server
//! knows them: one user record for each in `/run/userdb`, which `nss-systemd`
//! reads. They are other names of root with `ruddi-login` as the shell.
//! There are no records while SSH takes no passwords.

use std::collections::BTreeSet;
use std::io;
use std::path::Path;

use ruddi_apid::accounts::{Accounts, Role, is_user_name};
use ruddi_common::fsutil;
use serde_json::{Value, json};

use crate::Paths;

/// Marks our records; others stay.
const SERVICE: &str = "ruddi-login";
const SHELL: &str = "/usr/bin/ruddi-login";
const MAX_RECORD: u64 = 64 * 1024;

fn record(name: &str) -> String {
    let record = json!({
        "userName": name,
        "realName": "RuDDI administrator",
        "uid": 0,
        "gid": 0,
        "homeDirectory": "/root",
        "shell": SHELL,
        "disposition": "system",
        "service": SERVICE,
    });
    format!("{record}\n")
}

fn wanted(paths: &Paths) -> io::Result<BTreeSet<String>> {
    if !paths.ssh_takes_passwords() {
        return Ok(BTreeSet::new());
    }
    let names = Accounts::attach(&paths.api_dir)
        .read(|f| {
            f.users
                .iter()
                .filter(|u| u.role == Role::Admin)
                .map(|u| u.name.clone())
                .collect::<Vec<_>>()
        })
        .map_err(io::Error::other)?;
    // The name becomes a file name here.
    Ok(names
        .into_iter()
        .filter(|n| is_user_name(n) && !paths.is_system_user(n))
        .collect())
}

fn is_ours(path: &Path) -> bool {
    fsutil::read_limited(path, MAX_RECORD)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .is_some_and(|v| v.get("service").and_then(Value::as_str) == Some(SERVICE))
}

/// Makes the records match the accounts. With accounts that cannot be read
/// there is none.
pub fn sync(paths: &Paths) -> io::Result<()> {
    let wanted = wanted(paths);
    let empty = BTreeSet::new();
    let names = wanted.as_ref().unwrap_or(&empty);
    let dir = &paths.userdb_dir;
    std::fs::create_dir_all(dir)?;
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let kept = path
            .file_name()
            .and_then(|f| f.to_str())
            .and_then(|f| f.strip_suffix(".user"))
            .is_some_and(|n| names.contains(n));
        if !kept && is_ours(&path) {
            std::fs::remove_file(&path)?;
        }
    }
    for name in names {
        let path = dir.join(format!("{name}.user"));
        let text = record(name);
        if !std::fs::read(&path).is_ok_and(|old| old == text.as_bytes()) {
            fsutil::write_atomic(&path, text.as_bytes(), 0o644)?;
        }
    }
    wanted.map(|_| ())
}
