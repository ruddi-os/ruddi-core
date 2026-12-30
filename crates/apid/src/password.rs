//! Password hashing on one low-priority thread.
//!
//! A hash takes about a second and 19 MiB on a Pi 1. One at a time, behind
//! everything else, keeps a burst of sign-ins from slowing DNS or filling
//! the RAM; a full queue answers "busy" at once.
//!
//! The rules and the hash itself are in [`ruddi_common::password`].

use std::sync::OnceLock;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};

pub use ruddi_common::password::{check_new, is_hash};
use ruddi_common::password::{hash, verify};
use tokio::sync::oneshot;

const QUEUE: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    /// Too many sign-ins are waiting.
    #[error("too many sign-ins at once")]
    Busy,
    #[error("the password could not be hashed")]
    Failed,
}

enum Job {
    Hash(String, oneshot::Sender<Option<String>>),
    Verify(String, Option<String>, oneshot::Sender<bool>),
}

/// Handle to the hashing thread.
#[derive(Clone)]
pub struct Passwords {
    jobs: SyncSender<Job>,
}

impl Passwords {
    pub fn start() -> std::io::Result<Self> {
        let (jobs, queue) = sync_channel(QUEUE);
        std::thread::Builder::new()
            .name("password".into())
            .spawn(move || work(&queue))?;
        Ok(Self { jobs })
    }

    fn send(&self, job: Job) -> Result<(), PasswordError> {
        self.jobs.try_send(job).map_err(|e| match e {
            TrySendError::Full(_) => PasswordError::Busy,
            TrySendError::Disconnected(_) => PasswordError::Failed,
        })
    }

    pub async fn hash(&self, password: String) -> Result<String, PasswordError> {
        let (tx, rx) = oneshot::channel();
        self.send(Job::Hash(password, tx))?;
        rx.await.ok().flatten().ok_or(PasswordError::Failed)
    }

    /// True if the password fits the hash. `None` for the hash (no such
    /// user) takes as long and is false, so the time does not tell which
    /// names exist.
    pub async fn verify(
        &self,
        password: String,
        hash: Option<String>,
    ) -> Result<bool, PasswordError> {
        let (tx, rx) = oneshot::channel();
        self.send(Job::Verify(password, hash, tx))?;
        rx.await.map_err(|_| PasswordError::Failed)
    }
}

fn work(queue: &Receiver<Job>) {
    if let Err(e) = rustix::process::setpriority_process(Some(rustix::thread::gettid()), 10) {
        tracing::debug!(error = %e, "password thread keeps its priority");
    }
    while let Ok(job) = queue.recv() {
        // Before the first job of any kind, so that no answer is slower
        // than another because of it.
        let nobody = nobodys_hash();
        match job {
            // Nobody waits any more: the client went away.
            Job::Hash(_, tx) if tx.is_closed() => {}
            Job::Verify(_, _, tx) if tx.is_closed() => {}
            Job::Hash(password, tx) => {
                let _ = tx.send(hash(&password).ok());
            }
            Job::Verify(password, hash, tx) => {
                let right = verify(&password, hash.as_deref().unwrap_or(nobody));
                let _ = tx.send(right && hash.is_some());
            }
        }
    }
}

/// A hash of the usual cost that no password is known for. Made on first
/// use, from random bytes, so it cannot go out of step with the real ones.
fn nobodys_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        crate::crypto::random_text()
            .ok()
            .and_then(|p| hash(&p).ok())
            .unwrap_or_default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hashes_verify_and_unknown_users_do_not() {
        let p = Passwords::start().unwrap();
        let hash = p.hash("correct horse battery".into()).await.unwrap();
        let check = |pw: &str, h: Option<&str>| p.verify(pw.to_owned(), h.map(str::to_owned));
        assert_eq!(check("correct horse battery", Some(&hash)).await, Ok(true));
        assert_eq!(check("Correct horse battery", Some(&hash)).await, Ok(false));
        assert_eq!(check("anything at all", None).await, Ok(false));
        assert_eq!(check("anything at all", Some("garbage")).await, Ok(false));
        // Of the same cost as a real one, not refused early.
        assert!(is_hash(nobodys_hash()));
        let cost = |h: &str| h.split('$').nth(3).map(str::to_owned);
        assert_eq!(cost(nobodys_hash()), cost(&hash));
    }
}
