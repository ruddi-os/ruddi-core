//! Slows down guessing of passwords, codes and the setup code.
//!
//! A source gets a few tries, then has to wait, longer each time. A name
//! that many sources guess at only lets in sources that signed in to it
//! before, so a device gone bad on the LAN cannot lock the owner out.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

use rustix::time::{ClockId, clock_gettime};
use serde::{Deserialize, Serialize};

const FREE_TRIES: u32 = 5;
const FIRST_WAIT: u64 = 30;
const LONGEST_WAIT: u64 = 15 * 60;
/// After this long without a failure a source starts over.
const FORGET_AFTER: u64 = 60 * 60;
/// Failures per hour on one name before strangers have to wait.
const NAME_TRIES: u32 = 50;
const MAX_ENTRIES: usize = 512;
const KNOWN_SOURCES: usize = 64;

#[derive(Serialize, Deserialize)]
struct Failures {
    count: u32,
    /// Seconds since the start of the device.
    last: u64,
}

/// Who guessed wrong, and when. The daemon keeps it in memory;
/// `ruddi-login`, a new process for each sign-in, in a file.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Tries {
    sources: HashMap<IpAddr, Failures>,
    names: HashMap<String, Failures>,
    /// Where good sign-ins came from.
    known: VecDeque<(IpAddr, String)>,
}

#[derive(Default)]
pub struct Throttle(Mutex<Tries>);

/// Seconds since the start of the device, whatever happens to the clock.
pub fn uptime() -> u64 {
    u64::try_from(clock_gettime(ClockId::Boottime).tv_sec).unwrap_or(0)
}

fn wait(f: &Failures, free: u32, now: u64) -> Option<u64> {
    let over = f.count.checked_sub(free)?;
    let wait = FIRST_WAIT
        .saturating_mul(1u64.checked_shl(over).unwrap_or(u64::MAX))
        .min(LONGEST_WAIT);
    wait.checked_sub(now.saturating_sub(f.last))
        .filter(|w| *w > 0)
}

fn note<K: std::hash::Hash + Eq + Clone>(map: &mut HashMap<K, Failures>, key: K, now: u64) {
    map.retain(|_, f| now.saturating_sub(f.last) < FORGET_AFTER);
    if map.len() >= MAX_ENTRIES
        && !map.contains_key(&key)
        && let Some(oldest) = map
            .iter()
            .min_by_key(|(_, f)| (f.count >= FREE_TRIES, f.last))
            .map(|(k, _)| k.clone())
    {
        map.remove(&oldest);
    }
    let f = map.entry(key).or_insert(Failures {
        count: 0,
        last: now,
    });
    f.count = f.count.saturating_add(1);
    f.last = now;
}

impl Tries {
    /// Seconds to wait before the next try, if any.
    pub fn check(&self, source: IpAddr, name: &str, now: u64) -> Result<(), u32> {
        let mut left = self
            .sources
            .get(&source)
            .and_then(|f| wait(f, FREE_TRIES, now));
        if !self.known.iter().any(|(a, n)| *a == source && n == name) {
            left = left.max(self.names.get(name).and_then(|f| wait(f, NAME_TRIES, now)));
        }
        match left {
            Some(w) => Err(u32::try_from(w).unwrap_or(u32::MAX)),
            None => Ok(()),
        }
    }

    pub fn failed(&mut self, source: IpAddr, name: &str, now: u64) {
        note(&mut self.sources, source, now);
        note(&mut self.names, name.to_owned(), now);
    }

    /// A complete sign-in from this source.
    pub fn succeeded(&mut self, source: IpAddr, name: &str) {
        self.sources.remove(&source);
        let entry = (source, name.to_owned());
        self.known.retain(|k| *k != entry);
        if self.known.len() >= KNOWN_SOURCES {
            self.known.pop_front();
        }
        self.known.push_back(entry);
    }
}

impl Throttle {
    fn with<T>(&self, f: impl FnOnce(&mut Tries) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Seconds to wait before the next try, if any.
    pub fn check(&self, source: IpAddr, name: &str) -> Result<(), u32> {
        self.with(|t| t.check(source, name, uptime()))
    }

    pub fn failed(&self, source: IpAddr, name: &str) {
        self.with(|t| t.failed(source, name, uptime()));
    }

    /// A complete sign-in from this source.
    pub fn succeeded(&self, source: IpAddr, name: &str) {
        self.with(|t| t.succeeded(source, name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u32) -> IpAddr {
        IpAddr::from(u32::to_be_bytes(0x0a00_0000 + n))
    }

    #[test]
    fn waits_grow_and_end_with_success() {
        let mut t = Tries::default();
        let mut now = 1000;
        for _ in 0..5 {
            assert_eq!(t.check(ip(1), "anna", now), Ok(()));
            t.failed(ip(1), "anna", now);
        }
        assert_eq!(t.check(ip(1), "anna", now), Err(30));
        // Another name does not help, another device is not affected.
        assert_eq!(t.check(ip(1), "ben", now), Err(30));
        assert_eq!(t.check(ip(2), "anna", now), Ok(()));
        now += 30;
        assert_eq!(t.check(ip(1), "anna", now), Ok(()));
        t.failed(ip(1), "anna", now);
        assert_eq!(t.check(ip(1), "anna", now), Err(60));
        for _ in 0..80 {
            t.failed(ip(1), "x", now);
        }
        assert_eq!(t.check(ip(1), "anna", now), Err(900));
        t.succeeded(ip(1), "anna");
        assert_eq!(t.check(ip(1), "anna", now), Ok(()));
    }

    #[test]
    fn many_sources_cannot_lock_the_owner_out() {
        let mut t = Tries::default();
        let now = 1000;
        t.succeeded(ip(9999), "anna");
        for n in 0..200 {
            t.failed(ip(n), "anna", now);
        }
        assert!(t.check(ip(5000), "anna", now).is_err());
        assert_eq!(t.check(ip(9999), "anna", now), Ok(()));
        assert_eq!(t.check(ip(5000), "ben", now), Ok(()));
        // An hour later everything is as before.
        assert_eq!(t.check(ip(5000), "anna", now + FORGET_AFTER), Ok(()));
    }

    #[test]
    fn memory_is_bounded() {
        let mut t = Tries::default();
        let now = 1000;
        for _ in 0..6 {
            t.failed(ip(0), "anna", now);
        }
        for n in 1..5000 {
            t.failed(ip(n), &n.to_string(), now);
        }
        assert!(t.sources.len() <= MAX_ENTRIES && t.names.len() <= MAX_ENTRIES);
        // Those who have to wait are the last to be forgotten.
        assert!(t.check(ip(0), "anna", now).is_err());
    }

    #[test]
    fn a_file_remembers_everything() {
        let mut t = Tries::default();
        t.succeeded("fe80::1".parse().unwrap(), "ben");
        for _ in 0..6 {
            t.failed(ip(1), "anna", 1000);
        }
        let text = serde_json::to_string(&t).unwrap();
        let t: Tries = serde_json::from_str(&text).unwrap();
        assert_eq!(t.check(ip(1), "anna", 1010), Err(50));
        assert_eq!(t.known.len(), 1);
    }

    #[test]
    fn the_daemon_counts_too() {
        let t = Throttle::default();
        for _ in 0..5 {
            assert_eq!(t.check(ip(1), "anna"), Ok(()));
            t.failed(ip(1), "anna");
        }
        assert!(t.check(ip(1), "anna").is_err());
        t.succeeded(ip(1), "anna");
        assert_eq!(t.check(ip(1), "anna"), Ok(()));
    }
}
