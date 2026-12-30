//! Sign-in sessions and half-finished sign-ins. Only in RAM: a restart
//! signs everybody out.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::clock;
use crate::crypto::{self, NoRandom};

/// Ends without a request for this long. Pages that are open ask now and
/// then, so this is a closed tab.
const IDLE: Duration = Duration::from_secs(2 * 3600);
/// Ends at the latest.
const LONGEST: Duration = Duration::from_secs(12 * 3600);
const MAX_SESSIONS: usize = 100;
const MAX_PER_USER: usize = 20;

pub const CHALLENGE_TTL: Duration = Duration::from_secs(300);
const CHALLENGE_TRIES: u32 = 5;
const MAX_CHALLENGES: usize = 64;
/// Time to scan the QR code and type the first app code.
pub const TOTP_SETUP_TTL: Duration = Duration::from_secs(600);

/// What a session cookie stands for.
#[derive(Debug, Clone)]
pub struct Session {
    pub user: String,
    /// The user's epoch at sign-in; another one ends the session.
    pub epoch: u64,
    pub csrf: String,
    /// Unix seconds, for the UI.
    pub expires_at: i64,
    created: Instant,
    seen: Instant,
}

impl Session {
    fn expires(&self) -> Instant {
        (self.seen + IDLE).min(self.created + LONGEST)
    }
}

struct Challenge {
    user: String,
    epoch: u64,
    expires: Instant,
    tries_left: u32,
}

struct TotpSetup {
    epoch: u64,
    secret: String,
    expires: Instant,
}

#[derive(Default)]
struct State {
    /// By SHA-256 of the cookie value.
    sessions: HashMap<[u8; 32], Session>,
    challenges: HashMap<[u8; 32], Challenge>,
    setups: HashMap<String, TotpSetup>,
}

#[derive(Default)]
pub struct Sessions(Mutex<State>);

fn unix_at(when: Instant, now: Instant) -> i64 {
    let left = when.saturating_duration_since(now);
    clock::now().saturating_add(i64::try_from(left.as_secs()).unwrap_or(0))
}

impl Sessions {
    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Starts a session; returns the cookie value and the session.
    pub fn start(&self, user: &str, epoch: u64) -> Result<(String, Session), NoRandom> {
        let id = crypto::random_text()?;
        let now = Instant::now();
        let mut session = Session {
            user: user.to_owned(),
            epoch,
            csrf: crypto::random_text()?,
            expires_at: 0,
            created: now,
            seen: now,
        };
        session.expires_at = unix_at(session.expires(), now);
        self.with(|s| {
            s.sessions.retain(|_, x| x.expires() > now);
            let own = s.sessions.values().filter(|x| x.user == user).count();
            let make_room = if own >= MAX_PER_USER {
                Some(true)
            } else if s.sessions.len() >= MAX_SESSIONS {
                Some(false)
            } else {
                None
            };
            if let Some(own_only) = make_room
                && let Some(key) = s
                    .sessions
                    .iter()
                    .filter(|(_, x)| !own_only || x.user == user)
                    .min_by_key(|(_, x)| x.seen)
                    .map(|(k, _)| *k)
            {
                s.sessions.remove(&key);
            }
            s.sessions
                .insert(crypto::sha256(id.as_bytes()), session.clone());
        });
        Ok((id, session))
    }

    /// The session of a cookie value, and notes that it is in use.
    pub fn get(&self, id: &str) -> Option<Session> {
        let key = crypto::sha256(id.as_bytes());
        let now = Instant::now();
        self.with(|s| {
            let session = s.sessions.get_mut(&key)?;
            if session.expires() <= now {
                s.sessions.remove(&key);
                return None;
            }
            session.seen = now;
            session.expires_at = unix_at(session.expires(), now);
            Some(session.clone())
        })
    }

    /// The session of a cookie value, without using it.
    pub fn peek(&self, id: &str) -> Option<Session> {
        let key = crypto::sha256(id.as_bytes());
        let now = Instant::now();
        self.with(|s| s.sessions.get(&key).filter(|x| x.expires() > now).cloned())
    }

    pub fn end(&self, id: &str) {
        let key = crypto::sha256(id.as_bytes());
        self.with(|s| s.sessions.remove(&key));
    }

    /// Lets this session go on after its user's epoch changed.
    pub fn renew(&self, id: &str, epoch: u64) {
        let key = crypto::sha256(id.as_bytes());
        self.with(|s| {
            if let Some(session) = s.sessions.get_mut(&key) {
                session.epoch = epoch;
            }
        });
    }

    /// The password was right; what is left is a code. Returns the
    /// challenge and when it ends (unix seconds).
    pub fn challenge(&self, user: &str, epoch: u64) -> Result<(String, i64), NoRandom> {
        let id = crypto::random_text()?;
        let now = Instant::now();
        let expires = now + CHALLENGE_TTL;
        self.with(|s| {
            s.challenges.retain(|_, c| c.expires > now);
            if s.challenges.len() >= MAX_CHALLENGES
                && let Some(key) = s
                    .challenges
                    .iter()
                    .min_by_key(|(_, c)| c.expires)
                    .map(|(k, _)| *k)
            {
                s.challenges.remove(&key);
            }
            s.challenges.insert(
                crypto::sha256(id.as_bytes()),
                Challenge {
                    user: user.to_owned(),
                    epoch,
                    expires,
                    tries_left: CHALLENGE_TRIES,
                },
            );
        });
        Ok((id, unix_at(expires, now)))
    }

    /// Takes one try of a challenge: the user and epoch it is for, or
    /// `None` when it is over.
    pub fn try_challenge(&self, id: &str) -> Option<(String, u64)> {
        let key = crypto::sha256(id.as_bytes());
        self.with(|s| {
            let c = s.challenges.get_mut(&key)?;
            if c.expires <= Instant::now() || c.tries_left == 0 {
                s.challenges.remove(&key);
                return None;
            }
            c.tries_left -= 1;
            Some((c.user.clone(), c.epoch))
        })
    }

    pub fn end_challenge(&self, id: &str) {
        let key = crypto::sha256(id.as_bytes());
        self.with(|s| s.challenges.remove(&key));
    }

    /// Keeps a two-factor secret until its first code. Returns when it
    /// ends.
    pub fn begin_totp(&self, user: &str, epoch: u64, secret: &str) -> i64 {
        let now = Instant::now();
        let expires = now + TOTP_SETUP_TTL;
        self.with(|s| {
            s.setups.retain(|_, x| x.expires > now);
            s.setups.insert(
                user.to_owned(),
                TotpSetup {
                    epoch,
                    secret: secret.to_owned(),
                    expires,
                },
            );
        });
        unix_at(expires, now)
    }

    pub fn pending_totp(&self, user: &str, epoch: u64) -> Option<String> {
        self.with(|s| {
            let x = s.setups.get(user)?;
            (x.expires > Instant::now() && x.epoch == epoch).then(|| x.secret.clone())
        })
    }

    pub fn end_totp(&self, user: &str) {
        self.with(|s| s.setups.remove(user));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_are_found_by_their_cookie_only() {
        let s = Sessions::default();
        let (id, session) = s.start("anna", 1).unwrap();
        assert_eq!(s.get(&id).unwrap().csrf, session.csrf);
        assert!(s.get("x").is_none() && s.get(&session.csrf).is_none());
        s.renew(&id, 2);
        assert_eq!(s.get(&id).unwrap().epoch, 2);
        s.end(&id);
        assert!(s.get(&id).is_none());
    }

    #[test]
    fn one_user_cannot_push_the_others_out() {
        let s = Sessions::default();
        let (ben, _) = s.start("ben", 1).unwrap();
        let first = s.start("anna", 1).unwrap().0;
        for _ in 0..200 {
            s.start("anna", 1).unwrap();
        }
        assert!(s.get(&ben).is_some());
        assert!(s.get(&first).is_none());
        s.with(|s| assert_eq!(s.sessions.len(), MAX_PER_USER + 1));
    }

    #[test]
    fn a_challenge_has_five_tries() {
        let s = Sessions::default();
        let (id, _) = s.challenge("anna", 7).unwrap();
        for _ in 0..5 {
            assert_eq!(s.try_challenge(&id), Some(("anna".into(), 7)));
        }
        assert_eq!(s.try_challenge(&id), None);
        assert_eq!(s.try_challenge("other"), None);
    }

    #[test]
    fn a_two_factor_setup_belongs_to_one_password() {
        let s = Sessions::default();
        s.begin_totp("anna", 1, "SECRET");
        assert_eq!(s.pending_totp("anna", 1).as_deref(), Some("SECRET"));
        assert_eq!(s.pending_totp("anna", 2), None);
        assert_eq!(s.pending_totp("ben", 1), None);
        s.end_totp("anna");
        assert_eq!(s.pending_totp("anna", 1), None);
    }
}
