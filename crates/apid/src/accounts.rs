//! Users, API tokens and their file, `/data/api/accounts.json`.
//!
//! An admin in this file is what makes the device "claimed". The daemon and
//! `ruddi-apid account ...` both change the file, each under a lock, and
//! the daemon notices a new file by itself.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use ruddi_common::fsutil;
use rustix::fs::{Gid, Uid};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::clock;
use crate::crypto;
use crate::problem::Problem;

pub const ACCOUNTS_FILE: &str = "accounts.json";
const LOCK_FILE: &str = "accounts.lock";
const FORMAT: u32 = 1;
const MODE: u32 = 0o600;
const MAX_FILE_BYTES: u64 = 1024 * 1024;
pub const MAX_USERS: usize = 64;
pub const MAX_TOKENS: usize = 64;
/// Token secrets start with this, so a leaked one is easy to recognise.
const TOKEN_PREFIX: &str = "ruddi_";

/// admin can change settings; read_only can only view
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    ReadOnly,
}

/// read: view only. blocking: read plus pause and resume (home automation).
/// admin: everything except users, tokens and accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TokenScope {
    Read,
    Blocking,
    Admin,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub role: Role,
    /// Argon2id, PHC string.
    pub password_hash: String,
    /// Changes with everything that must end the user's sessions.
    pub epoch: u64,
    pub created: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_changed: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sign_in: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<Totp>,
}

/// Two-factor sign-in. The secret has to be kept as it is: codes are made
/// from it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totp {
    pub secret: String,
    /// Time step of the last accepted code.
    #[serde(default)]
    pub last_step: i64,
    /// SHA-256 of the unused recovery codes.
    #[serde(default)]
    pub recovery: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    pub id: String,
    pub name: String,
    pub scope: TokenScope,
    pub owner: String,
    /// SHA-256 of the secret.
    pub hash: String,
    pub created: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountsFile {
    format: u32,
    pub users: Vec<User>,
    pub tokens: Vec<Token>,
}

impl Default for AccountsFile {
    fn default() -> Self {
        Self {
            format: FORMAT,
            users: Vec::new(),
            tokens: Vec::new(),
        }
    }
}

// Hashes and secrets stay out of logs.
macro_rules! named_only {
    ($t:ty) => {
        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}({:?})", stringify!($t), self.name)
            }
        }
    };
}
named_only!(User);
named_only!(Token);

#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    #[error("no such user or token")]
    NotFound,
    #[error("that name is taken")]
    NameTaken,
    #[error("there must be at least one admin")]
    LastAdmin,
    #[error("the device already has an admin")]
    Claimed,
    #[error("no more than {0} are possible")]
    TooMany(usize),
    #[error(transparent)]
    NoRandom(#[from] crypto::NoRandom),
    #[error("the accounts file is damaged: {0}")]
    Damaged(String),
    #[error("accounts file: {0}")]
    Io(#[from] io::Error),
}

impl From<AccountError> for Problem {
    fn from(e: AccountError) -> Self {
        match e {
            AccountError::NotFound => Problem::not_found("No such user or token"),
            AccountError::NameTaken => Problem::conflict("That name is taken"),
            AccountError::LastAdmin => Problem::conflict("There must be at least one admin"),
            AccountError::Claimed => Problem::conflict("This device already has an admin"),
            AccountError::TooMany(n) => Problem::conflict(format!("At most {n} are possible")),
            AccountError::NoRandom(_) | AccountError::Damaged(_) | AccountError::Io(_) => {
                Problem::internal(e)
            }
        }
    }
}

type Result<T> = std::result::Result<T, AccountError>;

impl AccountsFile {
    pub fn is_claimed(&self) -> bool {
        self.users.iter().any(|u| u.role == Role::Admin)
    }

    pub fn user(&self, name: &str) -> Option<&User> {
        self.users.iter().find(|u| u.name == name)
    }

    pub fn user_mut(&mut self, name: &str) -> Result<&mut User> {
        self.users
            .iter_mut()
            .find(|u| u.name == name)
            .ok_or(AccountError::NotFound)
    }

    fn admins(&self) -> usize {
        self.users.iter().filter(|u| u.role == Role::Admin).count()
    }

    pub fn add_user(&mut self, name: &str, role: Role, password_hash: String) -> Result<User> {
        if self.user(name).is_some() {
            return Err(AccountError::NameTaken);
        }
        if self.users.len() >= MAX_USERS {
            return Err(AccountError::TooMany(MAX_USERS));
        }
        let user = User {
            name: name.to_owned(),
            role,
            password_hash,
            epoch: new_epoch()?,
            created: clock::now(),
            password_changed: None,
            last_sign_in: None,
            totp: None,
        };
        self.users.push(user.clone());
        Ok(user)
    }

    /// The first admin; fails if somebody was faster.
    pub fn claim(&mut self, name: &str, password_hash: String) -> Result<User> {
        if self.is_claimed() {
            return Err(AccountError::Claimed);
        }
        // Without an admin nobody could have made other accounts.
        self.users.clear();
        self.tokens.clear();
        self.add_user(name, Role::Admin, password_hash)?;
        // They are signed in from here.
        let user = self.user_mut(name)?;
        user.last_sign_in = Some(user.created);
        Ok(user.clone())
    }

    pub fn set_role(&mut self, name: &str, role: Role) -> Result<()> {
        let was = self.user(name).ok_or(AccountError::NotFound)?.role;
        if was == Role::Admin && role != Role::Admin && self.admins() == 1 {
            return Err(AccountError::LastAdmin);
        }
        self.user_mut(name)?.role = role;
        Ok(())
    }

    /// Sets a password hash and ends the user's sessions.
    pub fn set_password(&mut self, name: &str, password_hash: String) -> Result<u64> {
        let epoch = new_epoch()?;
        let user = self.user_mut(name)?;
        user.password_hash = password_hash;
        user.password_changed = Some(clock::now());
        user.epoch = epoch;
        Ok(epoch)
    }

    pub fn remove_user(&mut self, name: &str) -> Result<()> {
        let role = self.user(name).ok_or(AccountError::NotFound)?.role;
        if role == Role::Admin && self.admins() == 1 {
            return Err(AccountError::LastAdmin);
        }
        self.users.retain(|u| u.name != name);
        self.tokens.retain(|t| t.owner != name);
        Ok(())
    }

    /// Adds a token and returns it with its secret, which is not kept.
    pub fn add_token(
        &mut self,
        name: &str,
        scope: TokenScope,
        owner: &str,
        expires: Option<i64>,
    ) -> Result<(Token, String)> {
        if self.tokens.len() >= MAX_TOKENS {
            return Err(AccountError::TooMany(MAX_TOKENS));
        }
        let secret = format!("{TOKEN_PREFIX}{}", crypto::random_text()?);
        let token = Token {
            id: crypto::hex(&crypto::random::<8>()?),
            name: name.to_owned(),
            scope,
            owner: owner.to_owned(),
            hash: crypto::fingerprint(&secret),
            created: clock::now(),
            last_used: None,
            expires,
        };
        self.tokens.push(token.clone());
        Ok((token, secret))
    }
}

/// Works as the owner of the folder from here on, so that every file stays
/// readable for the daemon. Only for the calling thread: Linux keeps the
/// user of each thread.
pub fn become_owner(dir: &Path) -> io::Result<()> {
    let meta = std::fs::metadata(dir)?;
    if !rustix::process::geteuid().is_root() || meta.uid() == 0 {
        return Ok(());
    }
    let (uid, gid) = (Uid::from_raw(meta.uid()), Gid::from_raw(meta.gid()));
    rustix::thread::set_thread_groups(&[])?;
    rustix::thread::set_thread_res_gid(gid, gid, gid)?;
    rustix::thread::set_thread_res_uid(uid, uid, uid)?;
    Ok(())
}

pub fn new_epoch() -> std::result::Result<u64, crypto::NoRandom> {
    Ok(u64::from_be_bytes(crypto::random::<8>()?))
}

/// Lowercase letters, digits, `_`, `-` and `.`, starting with a letter.
pub fn is_user_name(name: &str) -> bool {
    name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.".contains(&b))
}

/// Which file was read, to notice when another one takes its place.
type Stamp = Option<(u64, u64, i64, i64)>;

fn stamp(path: &Path) -> Stamp {
    let m = std::fs::metadata(path).ok()?;
    Some((m.ino(), m.len(), m.mtime(), m.mtime_nsec()))
}

struct Loaded {
    file: std::result::Result<AccountsFile, String>,
    stamp: Stamp,
    /// Token use not written yet.
    used: HashMap<String, i64>,
}

pub struct Accounts {
    path: PathBuf,
    loaded: Mutex<Loaded>,
}

impl Accounts {
    /// Opens the accounts in `dir`. A missing file is a new device; a
    /// damaged one is an error on every use, never a new device.
    pub fn open(dir: &Path) -> Self {
        let _ = fsutil::clean_stale_temps(dir);
        Self::attach(dir)
    }

    /// The same for a program that runs next to the daemon: a file that the
    /// daemon is writing now is not stale.
    pub fn attach(dir: &Path) -> Self {
        let path = dir.join(ACCOUNTS_FILE);
        let stamp = stamp(&path);
        let file = read(&path);
        if let Err(e) = &file {
            tracing::error!(file = %path.display(), "{e}");
        }
        Self {
            path,
            loaded: Mutex::new(Loaded {
                file,
                stamp,
                used: HashMap::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Loaded> {
        let mut l = self.loaded.lock().unwrap_or_else(PoisonError::into_inner);
        let stamp = stamp(&self.path);
        if stamp != l.stamp {
            tracing::info!("accounts were changed outside the daemon");
            l.file = read(&self.path);
            l.stamp = stamp;
        }
        l
    }

    /// Runs `f` on the current accounts.
    pub fn read<T>(&self, f: impl FnOnce(&AccountsFile) -> T) -> Result<T> {
        let l = self.lock();
        match &l.file {
            Ok(file) => Ok(f(file)),
            Err(e) => Err(AccountError::Damaged(e.clone())),
        }
    }

    pub fn is_claimed(&self) -> Result<bool> {
        self.read(AccountsFile::is_claimed)
    }

    pub fn user(&self, name: &str) -> Result<Option<User>> {
        self.read(|f| f.user(name).cloned())
    }

    /// Changes the accounts and stores them before anything else sees the
    /// change. Waits for the card: call it from a blocking task.
    pub fn update<T>(&self, f: impl FnOnce(&mut AccountsFile) -> Result<T>) -> Result<T> {
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(MODE)
            .open(self.path.with_file_name(LOCK_FILE))?;
        rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive)
            .map_err(io::Error::from)?;
        let mut l = self.lock();
        let mut next = match &l.file {
            Ok(file) => file.clone(),
            Err(e) => return Err(AccountError::Damaged(e.clone())),
        };
        let out = f(&mut next)?;
        for t in &mut next.tokens {
            t.last_used = l.used.get(&t.id).copied().max(t.last_used);
        }
        if l.file.as_ref().is_ok_and(|now| *now == next) {
            return Ok(out);
        }
        let bytes = serde_json::to_vec_pretty(&next).map_err(io::Error::other)?;
        fsutil::write_atomic_keep_prev(&self.path, &bytes, MODE)?;
        l.stamp = stamp(&self.path);
        l.file = Ok(next);
        l.used.clear();
        Ok(out)
    }

    /// The token with this secret, if it is valid now, and its owner.
    pub fn token(&self, secret: &str) -> Result<Option<(Token, User)>> {
        if !secret.starts_with(TOKEN_PREFIX) {
            return Ok(None);
        }
        let hash = crypto::fingerprint(secret);
        let now = clock::now();
        let found = self.read(|f| {
            let t = f.tokens.iter().find(|t| crypto::same(&t.hash, &hash))?;
            if t.expires.is_some_and(|e| e <= now) {
                return None;
            }
            Some((t.clone(), f.user(&t.owner)?.clone()))
        })?;
        if let Some((t, _)) = &found {
            self.lock().used.insert(t.id.clone(), now);
        }
        Ok(found)
    }

    /// When a token was last used, also if that is not stored yet.
    pub fn last_used(&self, token: &Token) -> Option<i64> {
        self.lock()
            .used
            .get(&token.id)
            .copied()
            .max(token.last_used)
    }

    /// Stores when tokens were used. Called now and then, not per request,
    /// to spare the card.
    pub fn store_last_used(&self) {
        if self.lock().used.is_empty() {
            return;
        }
        if let Err(e) = self.update(|_| Ok(())) {
            tracing::warn!("when tokens were used is not stored: {e}");
        }
    }

    /// For `ruddi-apid account set-password`: puts an unreadable file aside
    /// and starts a new one.
    pub fn set_aside_damaged(&self) -> io::Result<Option<PathBuf>> {
        let mut l = self.lock();
        if l.file.is_ok() {
            return Ok(None);
        }
        let aside = self.path.with_extension("json.damaged");
        std::fs::rename(&self.path, &aside)?;
        let _ = std::fs::remove_file(fsutil::prev_path(&self.path));
        l.file = Ok(AccountsFile::default());
        l.stamp = None;
        Ok(Some(aside))
    }
}

/// Reads the file, or the generation before it when it is damaged.
fn read(path: &Path) -> std::result::Result<AccountsFile, String> {
    match read_one(path) {
        Ok(Some(file)) => Ok(file),
        Ok(None) => Ok(AccountsFile::default()),
        Err(e) => match read_one(&fsutil::prev_path(path)) {
            Ok(Some(file)) => {
                tracing::error!(file = %path.display(), "{e}; using the version before it");
                Ok(file)
            }
            _ => Err(e),
        },
    }
}

fn read_one(path: &Path) -> std::result::Result<Option<AccountsFile>, String> {
    let bytes = match fsutil::read_limited(path, MAX_FILE_BYTES) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read it: {e}")),
    };
    let file: AccountsFile =
        serde_json::from_slice(&bytes).map_err(|e| format!("cannot parse it: {e}"))?;
    if file.format != FORMAT {
        return Err(format!("format {} is not known", file.format));
    }
    Ok(Some(file))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn a_change_survives_a_restart_and_shows_up_elsewhere() {
        let d = dir();
        let a = Accounts::open(d.path());
        assert!(!a.is_claimed().unwrap());
        let b = Accounts::open(d.path());
        a.update(|f| f.claim("anna", "h1".into())).unwrap();
        assert!(b.is_claimed().unwrap());
        b.update(|f| f.set_password("anna", "h2".into())).unwrap();
        assert_eq!(a.user("anna").unwrap().unwrap().password_hash, "h2");
        assert!(matches!(
            a.update(|f| f.claim("eve", "h".into())),
            Err(AccountError::Claimed)
        ));
        let mode = std::fs::metadata(d.path().join(ACCOUNTS_FILE))
            .unwrap()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn there_is_always_an_admin() {
        let d = dir();
        let a = Accounts::open(d.path());
        a.update(|f| f.claim("anna", "h".into())).unwrap();
        a.update(|f| f.add_user("ben", Role::ReadOnly, "h".into()))
            .unwrap();
        for r in [
            a.update(|f| f.remove_user("anna")),
            a.update(|f| f.set_role("anna", Role::ReadOnly)),
        ] {
            assert!(matches!(r, Err(AccountError::LastAdmin)));
        }
        a.update(|f| f.set_role("ben", Role::Admin)).unwrap();
        a.update(|f| f.remove_user("anna")).unwrap();
        assert!(matches!(
            a.update(|f| f.remove_user("anna")),
            Err(AccountError::NotFound)
        ));
    }

    #[test]
    fn tokens_work_until_they_expire_or_their_owner_goes() {
        let d = dir();
        let a = Accounts::open(d.path());
        a.update(|f| f.claim("anna", "h".into())).unwrap();
        a.update(|f| f.add_user("ben", Role::Admin, "h".into()))
            .unwrap();
        let add = |owner: &str, expires| {
            a.update(|f| f.add_token("t", TokenScope::Read, owner, expires))
                .unwrap()
        };
        let (token, secret) = add("ben", None);
        let (_, old) = add("anna", Some(clock::now() - 1));
        assert_eq!(a.token(&secret).unwrap().unwrap().1.name, "ben");
        assert!(a.token(&old).unwrap().is_none());
        assert!(a.token("ruddi_guess").unwrap().is_none());
        assert!(a.token(&token.hash).unwrap().is_none());
        // The secret itself is nowhere in the file.
        let text = std::fs::read_to_string(d.path().join(ACCOUNTS_FILE)).unwrap();
        assert!(!text.contains(&secret[6..]) && !text.contains("last_used"));
        a.store_last_used();
        let text = std::fs::read_to_string(d.path().join(ACCOUNTS_FILE)).unwrap();
        assert!(text.contains("last_used"));
        a.update(|f| f.remove_user("ben")).unwrap();
        assert!(a.token(&secret).unwrap().is_none());
    }

    #[test]
    fn a_damaged_file_is_never_a_new_device() {
        let d = dir();
        let path = d.path().join(ACCOUNTS_FILE);
        let a = Accounts::open(d.path());
        a.update(|f| f.claim("anna", "h".into())).unwrap();
        a.update(|f| f.set_password("anna", "h2".into())).unwrap();
        // The version before still has the admin.
        std::fs::write(&path, b"{\"format\":1,").unwrap();
        assert!(a.is_claimed().unwrap());
        std::fs::remove_file(fsutil::prev_path(&path)).unwrap();
        for bytes in [
            &b""[..],
            b"\0\0\0\0",
            b"{\"format\":9,\"users\":[],\"tokens\":[]}",
        ] {
            std::fs::write(&path, bytes).unwrap();
            let fresh = Accounts::open(d.path());
            assert!(matches!(fresh.is_claimed(), Err(AccountError::Damaged(_))));
            assert!(fresh.update(|f| f.claim("eve", "h".into())).is_err());
        }
        let a = Accounts::open(d.path());
        assert!(a.set_aside_damaged().unwrap().is_some());
        assert!(!a.is_claimed().unwrap());
        assert!(a.set_aside_damaged().unwrap().is_none());
    }

    #[test]
    fn user_names() {
        for good in ["a", "anna", "anna.b-2_x", &"a".repeat(64)] {
            assert!(is_user_name(good), "{good}");
        }
        for bad in [
            "",
            "Anna",
            "2anna",
            "-a",
            "änna",
            "a b",
            "a/b",
            &"a".repeat(65),
        ] {
            assert!(!is_user_name(bad), "{bad}");
        }
    }
}
