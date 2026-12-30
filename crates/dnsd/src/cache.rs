//! Answer cache: upstream answers keyed by question and DNSSEC bits, with
//! TTL-aware expiry and negative caching (RFC 2308). Policy (lists, rules,
//! groups, CNAME inspection, rebinding protection) is applied when an
//! entry is served, so a list change or a client's group takes effect
//! without flushing the cache.
//!
//! How long answers are kept comes from [`Limits`] (the `dns.cache_*`
//! settings). Expired entries are kept for `Limits::stale_max` so they can
//! still answer when no upstream does (serve-stale, RFC 8767), with a TTL
//! of [`STALE_TTL`]. Entries that are asked for again late in their life
//! are reported for prefetch, so popular names are refreshed before they
//! expire.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use hickory_proto::op::ResponseCode;
use hickory_proto::rr::{RData, Record, RecordType};
use ruddi_common::dnsconfig::DnsConfig;

/// Negative answers without an SOA are kept this long.
pub const DEFAULT_NEGATIVE_TTL: u32 = 30;
/// TTL of a stale answer (RFC 8767, section 4).
pub const STALE_TTL: u32 = 30;
/// Prefetch when less than this share (1/n) of the TTL is left...
const PREFETCH_SHARE: u32 = 10;
/// ...the entry was asked for at least this often...
const PREFETCH_HITS: u32 = 2;
/// ...and its TTL is at least this long.
const PREFETCH_MIN_TTL: u32 = 10;

/// How long answers are kept (`dns.cache_min_ttl`, `cache_max_ttl`,
/// `cache_max_negative_ttl`, `serve_stale_max_seconds`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Seconds an answer is kept at least.
    pub min_ttl: u32,
    /// Seconds an answer is kept at most.
    pub max_ttl: u32,
    /// Seconds a negative answer is kept at most (RFC 2308 suggests 1-3
    /// hours); 0: not kept.
    pub max_negative_ttl: u32,
    /// How long after expiry an entry may still answer.
    pub stale_max: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self::from_config(&DnsConfig::default())
    }
}

impl Limits {
    pub fn from_config(d: &DnsConfig) -> Self {
        Self {
            min_ttl: d.cache_min_ttl,
            max_ttl: d.cache_max_ttl,
            max_negative_ttl: d.cache_max_negative_ttl,
            stale_max: Duration::from_secs(u64::from(d.serve_stale_max_seconds)),
        }
    }

    /// Whether entries stored under `self` would be kept differently under
    /// `other` (the stale time aside, which counts from expiry).
    pub fn same_ttls(&self, other: &Self) -> bool {
        (self.min_ttl, self.max_ttl, self.max_negative_ttl)
            == (other.min_ttl, other.max_ttl, other.max_negative_ttl)
    }

    /// Brings every TTL in `a` within the limits, so devices are told how
    /// long it is kept here, and returns that time; `None` when the answer
    /// must not be cached (an error, or a negative answer with
    /// `max_negative_ttl` 0).
    pub fn apply(&self, a: &mut Answer) -> Option<u32> {
        let (low, high) = match a.rcode {
            ResponseCode::NoError if !a.answers.is_empty() => (self.min_ttl, self.max_ttl),
            ResponseCode::NoError | ResponseCode::NXDomain => {
                let high = self.max_negative_ttl;
                (self.min_ttl.min(high), high)
            }
            _ => return None,
        };
        let ttl = match a.rcode {
            ResponseCode::NoError if !a.answers.is_empty() => {
                a.answers.iter().map(|r| r.ttl).min()?
            }
            _ => negative_ttl(a),
        }
        .clamp(low, high);
        for r in records_mut(a) {
            r.ttl = r.ttl.clamp(low, high);
        }
        (ttl > 0).then_some(ttl)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    pub name: String,
    pub qtype: u16,
    pub dnssec_ok: bool,
    pub checking_disabled: bool,
}

/// An upstream answer as stored.
#[derive(Debug, Clone)]
pub struct Answer {
    pub rcode: ResponseCode,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
    /// The upstream set AD (validated data).
    pub authentic: bool,
}

#[derive(Debug)]
struct Entry {
    answer: Answer,
    stored: Instant,
    expires: Instant,
    ttl: u32,
    hits: u32,
    seq: u64,
}

/// A cache hit.
#[derive(Debug, Clone)]
pub struct Hit {
    pub answer: Answer,
    /// Refresh this entry in the background.
    pub prefetch: bool,
}

/// One entry for the snapshot.
#[derive(Debug, Clone)]
pub struct Saved {
    pub key: Key,
    pub answer: Answer,
    /// Seconds of life left (negative: expired that long ago).
    pub remaining: i64,
    pub ttl: u32,
}

#[derive(Debug)]
pub struct Cache {
    max: usize,
    keep_stale: bool,
    limits: Limits,
    map: HashMap<Key, Entry>,
    /// Insertion order for eviction; stale keys are skipped by `seq`.
    order: VecDeque<(Key, u64)>,
    seq: u64,
}

impl Cache {
    pub fn new(max: usize) -> Self {
        Self {
            max,
            keep_stale: false,
            limits: Limits::default(),
            map: HashMap::new(),
            order: VecDeque::new(),
            seq: 0,
        }
    }

    /// Keep expired entries for serve-stale.
    pub fn set_keep_stale(&mut self, on: bool) {
        self.keep_stale = on;
    }

    /// How long answers are kept from here on.
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn capacity(&self) -> usize {
        self.max
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    /// A live entry with TTLs counted down by its age.
    pub fn get(&mut self, key: &Key, now: Instant) -> Option<Hit> {
        let keep = self.keep_stale;
        let stale_max = self.limits.stale_max;
        let e = self.map.get_mut(key)?;
        if now >= e.expires {
            if !keep || now >= e.expires + stale_max {
                self.map.remove(key);
            }
            return None;
        }
        e.hits = e.hits.saturating_add(1);
        let left =
            u32::try_from(e.expires.saturating_duration_since(now).as_secs()).unwrap_or(u32::MAX);
        let prefetch = e.ttl >= PREFETCH_MIN_TTL
            && e.hits >= PREFETCH_HITS
            && left.saturating_mul(PREFETCH_SHARE) <= e.ttl;
        let age =
            u32::try_from(now.saturating_duration_since(e.stored).as_secs()).unwrap_or(u32::MAX);
        let mut a = e.answer.clone();
        for r in records_mut(&mut a) {
            r.ttl = r.ttl.saturating_sub(age);
        }
        Some(Hit {
            answer: a,
            prefetch,
        })
    }

    /// An expired entry (not older than `Limits::stale_max`) with every
    /// TTL set to [`STALE_TTL`], for when no upstream answers.
    pub fn get_stale(&self, key: &Key, now: Instant) -> Option<Answer> {
        let e = self.map.get(key)?;
        if now < e.expires || now >= e.expires + self.limits.stale_max {
            return None;
        }
        let mut a = e.answer.clone();
        for r in records_mut(&mut a) {
            r.ttl = STALE_TTL;
        }
        Some(a)
    }

    /// Stores an upstream answer for as long as the limits allow (its TTLs
    /// brought within them first).
    pub fn insert(&mut self, key: Key, mut answer: Answer, now: Instant) {
        let Some(ttl) = self.limits.apply(&mut answer) else {
            return;
        };
        self.insert_for(key, answer, ttl, i64::from(ttl), now);
    }

    /// Stores an entry with `remaining` seconds of its `ttl` left
    /// (negative: already expired; used when loading a snapshot).
    pub fn insert_for(&mut self, key: Key, answer: Answer, ttl: u32, remaining: i64, now: Instant) {
        if self.max == 0 || ttl == 0 {
            return;
        }
        let expires = if remaining >= 0 {
            now + Duration::from_secs(remaining.unsigned_abs())
        } else {
            let ago = Duration::from_secs(remaining.unsigned_abs());
            if !self.keep_stale || ago >= self.limits.stale_max {
                return;
            }
            match now.checked_sub(ago) {
                Some(t) => t,
                None => return,
            }
        };
        while self.map.len() >= self.max {
            if !self.evict_one(now) {
                break;
            }
        }
        self.seq += 1;
        self.order.push_back((key.clone(), self.seq));
        // The age of a restored entry counts from its original store time.
        let stored = expires
            .checked_sub(Duration::from_secs(u64::from(ttl)))
            .unwrap_or(now);
        self.map.insert(
            key,
            Entry {
                answer,
                stored,
                expires,
                ttl,
                hits: 0,
                seq: self.seq,
            },
        );
        // Keep the order queue from growing without bound when keys are
        // overwritten often.
        if self.order.len() > self.max.saturating_mul(2).max(64) {
            let map = &self.map;
            self.order
                .retain(|(k, s)| map.get(k).is_some_and(|e| e.seq == *s));
        }
    }

    /// Every entry still worth keeping, for the snapshot.
    pub fn saved(&self, now: Instant) -> Vec<Saved> {
        let mut out = Vec::with_capacity(self.map.len());
        for (k, e) in &self.map {
            let remaining = if now < e.expires {
                i64::try_from(e.expires.saturating_duration_since(now).as_secs())
                    .unwrap_or(i64::MAX)
            } else {
                -i64::try_from(now.saturating_duration_since(e.expires).as_secs())
                    .unwrap_or(i64::MAX)
            };
            if remaining < 0 && (!self.keep_stale || now >= e.expires + self.limits.stale_max) {
                continue;
            }
            // Stored TTLs are as received; the snapshot keeps them so the
            // countdown can be rebuilt from `remaining`.
            out.push(Saved {
                key: k.clone(),
                answer: e.answer.clone(),
                remaining,
                ttl: e.ttl,
            });
        }
        out
    }

    /// Drops the oldest entry, expired ones first. Returns `false` when
    /// nothing is left.
    fn evict_one(&mut self, now: Instant) -> bool {
        // An expired entry anywhere near the front goes before a live one.
        let expired = self.order.iter().take(32).position(|(k, s)| {
            self.map
                .get(k)
                .is_some_and(|e| e.seq == *s && now >= e.expires)
        });
        if let Some(i) = expired
            && let Some((k, _)) = self.order.remove(i)
        {
            self.map.remove(&k);
            return true;
        }
        while let Some((k, s)) = self.order.pop_front() {
            if self.map.get(&k).is_some_and(|e| e.seq == s) {
                self.map.remove(&k);
                return true;
            }
        }
        false
    }
}

fn records_mut(a: &mut Answer) -> impl Iterator<Item = &mut Record> {
    a.answers
        .iter_mut()
        .chain(a.authorities.iter_mut())
        .chain(a.additionals.iter_mut())
}

/// RFC 2308: the minimum of the SOA's TTL and its MINIMUM field.
fn negative_ttl(a: &Answer) -> u32 {
    a.authorities
        .iter()
        .find_map(|r| match (r.record_type(), &r.data) {
            (RecordType::SOA, RData::SOA(soa)) => Some(r.ttl.min(soa.minimum)),
            _ => None,
        })
        .unwrap_or(DEFAULT_NEGATIVE_TTL)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use hickory_proto::rr::Name;
    use hickory_proto::rr::rdata::{A, SOA};

    fn key(n: &str) -> Key {
        Key {
            name: n.into(),
            qtype: 1,
            dnssec_ok: false,
            checking_disabled: false,
        }
    }

    fn a_answer(ttl: u32) -> Answer {
        Answer {
            rcode: ResponseCode::NoError,
            answers: vec![Record::from_rdata(
                Name::from_ascii("www.example.").unwrap(),
                ttl,
                RData::A(A("192.0.2.1".parse().unwrap())),
            )],
            authorities: vec![],
            additionals: vec![],
            authentic: false,
        }
    }

    #[test]
    fn ttls_count_down_and_expire() {
        let mut c = Cache::new(10);
        let t0 = Instant::now();
        c.insert(key("www.example"), a_answer(300), t0);
        let a = c
            .get(&key("www.example"), t0 + Duration::from_secs(100))
            .unwrap();
        assert_eq!(a.answer.answers[0].ttl, 200);
        assert!(
            c.get(&key("www.example"), t0 + Duration::from_secs(300))
                .is_none()
        );
        assert!(c.is_empty());
    }

    #[test]
    fn negative_answers_use_the_soa_minimum() {
        let soa = Record::from_rdata(
            Name::from_ascii("example.").unwrap(),
            3600,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example.").unwrap(),
                Name::from_ascii("h.example.").unwrap(),
                1,
                7200,
                900,
                86400,
                60,
            )),
        );
        let a = Answer {
            rcode: ResponseCode::NXDomain,
            answers: vec![],
            authorities: vec![soa],
            additionals: vec![],
            authentic: false,
        };
        let limits = Limits::default();
        let mut b = a.clone();
        assert_eq!(limits.apply(&mut b), Some(60));
        let short = Limits {
            max_negative_ttl: 30,
            ..limits
        };
        let mut b = a.clone();
        assert_eq!(short.apply(&mut b), Some(30));
        assert_eq!(b.authorities[0].ttl, 30, "the SOA says so too");
        let off = Limits {
            max_negative_ttl: 0,
            min_ttl: 300,
            ..limits
        };
        assert_eq!(off.apply(&mut a.clone()), None);
        let mut servfail = Answer {
            rcode: ResponseCode::ServFail,
            ..a
        };
        assert_eq!(limits.apply(&mut servfail), None);
    }

    #[test]
    fn ttls_are_brought_within_the_limits() {
        let limits = Limits {
            min_ttl: 120,
            max_ttl: 3600,
            ..Limits::default()
        };
        for (ttl, kept) in [(0, 120), (30, 120), (600, 600), (90_000, 3600)] {
            let mut a = a_answer(ttl);
            assert_eq!(limits.apply(&mut a), Some(kept), "{ttl}");
            assert_eq!(a.answers[0].ttl, kept, "devices are told {kept}");
        }
        // As the upstream says by default; TTL 0 is not kept.
        let mut a = a_answer(0);
        assert_eq!(Limits::default().apply(&mut a), None);
        let mut a = a_answer(100_000);
        assert_eq!(Limits::default().apply(&mut a), Some(86_400));

        let mut c = Cache::new(10);
        c.set_limits(limits);
        let t0 = Instant::now();
        c.insert(key("short"), a_answer(5), t0);
        let hit = c.get(&key("short"), t0 + Duration::from_secs(100)).unwrap();
        assert_eq!(hit.answer.answers[0].ttl, 20);
        assert!(
            c.get(&key("short"), t0 + Duration::from_secs(120))
                .is_none()
        );
    }

    #[test]
    fn evicts_oldest_when_full() {
        let mut c = Cache::new(2);
        let t = Instant::now();
        c.insert(key("a"), a_answer(60), t);
        c.insert(key("b"), a_answer(60), t);
        c.insert(key("a"), a_answer(60), t); // overwrite keeps one entry
        assert_eq!(c.len(), 2);
        c.insert(key("c"), a_answer(60), t);
        assert_eq!(c.len(), 2);
        assert!(c.get(&key("b"), t).is_none(), "oldest live entry evicted");
        assert!(c.get(&key("c"), t).is_some());
        let mut off = Cache::new(0);
        off.insert(key("a"), a_answer(60), t);
        assert!(off.is_empty());
    }

    #[test]
    fn stale_entries_answer_only_when_asked_for_stale() {
        let mut c = Cache::new(10);
        c.set_keep_stale(true);
        let t0 = Instant::now();
        c.insert(key("www.example"), a_answer(60), t0);
        let late = t0 + Duration::from_secs(120);
        assert!(c.get(&key("www.example"), late).is_none());
        assert_eq!(c.len(), 1, "kept for serve-stale");
        let a = c.get_stale(&key("www.example"), late).unwrap();
        assert_eq!(a.answers[0].ttl, STALE_TTL);
        assert!(c.get_stale(&key("www.example"), t0).is_none(), "still live");
        let gone = t0 + Duration::from_secs(60) + c.limits().stale_max;
        assert!(c.get_stale(&key("www.example"), gone).is_none());
        assert!(c.get(&key("www.example"), gone).is_none());
        assert!(c.is_empty());

        let mut hour = Cache::new(10);
        hour.set_keep_stale(true);
        hour.set_limits(Limits {
            stale_max: Duration::from_secs(3600),
            ..Limits::default()
        });
        hour.insert(key("a"), a_answer(60), t0);
        assert!(
            hour.get_stale(&key("a"), t0 + Duration::from_secs(3000))
                .is_some()
        );
        assert!(
            hour.get_stale(&key("a"), t0 + Duration::from_secs(3660))
                .is_none()
        );

        let mut no = Cache::new(10);
        no.insert(key("a"), a_answer(60), t0);
        assert!(no.get(&key("a"), late).is_none());
        assert!(no.is_empty(), "dropped at once without serve-stale");
    }

    #[test]
    fn popular_entries_ask_for_prefetch_near_the_end() {
        let mut c = Cache::new(10);
        let t0 = Instant::now();
        c.insert(key("a"), a_answer(100), t0);
        assert!(!c.get(&key("a"), t0).unwrap().prefetch);
        assert!(
            !c.get(&key("a"), t0 + Duration::from_secs(50))
                .unwrap()
                .prefetch
        );
        assert!(
            c.get(&key("a"), t0 + Duration::from_secs(95))
                .unwrap()
                .prefetch
        );
        c.insert(key("short"), a_answer(5), t0);
        c.get(&key("short"), t0);
        assert!(
            !c.get(&key("short"), t0 + Duration::from_secs(4))
                .unwrap()
                .prefetch
        );
    }

    #[test]
    fn snapshot_entries_round_trip() {
        let mut c = Cache::new(10);
        c.set_keep_stale(true);
        let t0 = Instant::now() + Duration::from_secs(1000);
        c.insert(key("live"), a_answer(300), t0);
        c.insert(key("old"), a_answer(60), t0 - Duration::from_secs(100));
        let mut saved = c.saved(t0 + Duration::from_secs(100));
        saved.sort_by(|a, b| a.key.name.cmp(&b.key.name));
        assert_eq!(saved[0].key.name, "live");
        assert_eq!(saved[0].remaining, 200);
        assert_eq!(saved[1].remaining, -140);

        let mut d = Cache::new(10);
        d.set_keep_stale(true);
        let t1 = Instant::now() + Duration::from_secs(5000);
        for e in saved {
            d.insert_for(e.key, e.answer, e.ttl, e.remaining, t1);
        }
        let hit = d.get(&key("live"), t1).unwrap();
        assert_eq!(hit.answer.answers[0].ttl, 200);
        assert!(d.get(&key("old"), t1).is_none());
        assert!(d.get_stale(&key("old"), t1).is_some());
    }

    #[test]
    fn expired_entries_are_evicted_first() {
        let mut c = Cache::new(2);
        c.set_keep_stale(true);
        let t = Instant::now();
        c.insert(key("live"), a_answer(600), t);
        c.insert(key("short"), a_answer(10), t);
        let later = t + Duration::from_secs(20);
        c.insert(key("new"), a_answer(600), later);
        assert!(c.get(&key("live"), later).is_some());
        assert!(c.get_stale(&key("short"), later).is_none());
    }
}
