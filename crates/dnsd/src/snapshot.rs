//! Cache snapshot (plan 5.1 step 7): written to `/data/state/dnsd/cache.bin`
//! on a clean stop and read at start, so a restart or an update reboot
//! does not begin with a cold cache.
//!
//! Format, all integers big-endian:
//! - magic `RUDDICS\0`, version `u32`, saved-at unix seconds `u64`,
//!   entry count `u32`;
//! - per entry: flags `u8` (bit 0 DO, bit 1 CD), stored TTL `u32`,
//!   seconds left `i64` (negative: expired), message length `u32`, then a
//!   DNS message holding the question, rcode, AD bit and the records;
//! - FNV-1a 64 of everything before it.
//!
//! Anything unexpected (wrong magic or version, bad checksum, a message
//! that does not parse) discards the whole file: it is only a cache.

use std::time::Instant;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{DNSClass, Name, RecordType};

use crate::cache::{Answer, Key, Saved};

const MAGIC: &[u8; 8] = b"RUDDICS\0";
const VERSION: u32 = 1;
/// Largest snapshot read or written.
pub const MAX_BYTES: usize = 64 * 1024 * 1024;

fn fnv1a(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Serialises cache entries; entries that cannot be encoded are skipped.
pub fn encode(entries: &[Saved], saved_at: u64) -> Vec<u8> {
    let mut body = Vec::new();
    let mut count: u32 = 0;
    for e in entries {
        let Some(msg) = to_message(e) else { continue };
        let Ok(bytes) = msg.to_vec() else { continue };
        let Ok(len) = u32::try_from(bytes.len()) else {
            continue;
        };
        if body.len() + bytes.len() + 64 > MAX_BYTES {
            break;
        }
        let flags = u8::from(e.key.dnssec_ok) | (u8::from(e.key.checking_disabled) << 1);
        body.push(flags);
        body.extend_from_slice(&e.ttl.to_be_bytes());
        body.extend_from_slice(&e.remaining.to_be_bytes());
        body.extend_from_slice(&len.to_be_bytes());
        body.extend_from_slice(&bytes);
        count += 1;
    }
    let mut out = Vec::with_capacity(body.len() + 32);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&saved_at.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&body);
    let sum = fnv1a(&out);
    out.extend_from_slice(&sum.to_be_bytes());
    out
}

fn to_message(e: &Saved) -> Option<Message> {
    let name = Name::from_ascii(format!("{}.", e.key.name)).ok()?;
    let mut m = Message::new(0, MessageType::Response, OpCode::Query);
    let mut q = Query::query(name, RecordType::from(e.key.qtype));
    q.set_query_class(DNSClass::IN);
    m.add_query(q);
    m.metadata.response_code = e.answer.rcode;
    m.metadata.authentic_data = e.answer.authentic;
    m.insert_answers(e.answer.answers.clone());
    m.insert_authorities(e.answer.authorities.clone());
    m.insert_additionals(e.answer.additionals.clone());
    Some(m)
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (h, t) = self.b.split_at_checked(n)?;
        self.b = t;
        Some(h)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
}

/// Parsed entries and the time the snapshot was written.
#[derive(Debug)]
pub struct Loaded {
    pub saved_at: u64,
    pub entries: Vec<Saved>,
}

pub fn decode(data: &[u8]) -> Result<Loaded, &'static str> {
    if data.len() > MAX_BYTES {
        return Err("too large");
    }
    let (body, sum) = data.split_last_chunk::<8>().ok_or("too short")?;
    if fnv1a(body) != u64::from_be_bytes(*sum) {
        return Err("checksum mismatch");
    }
    let mut r = Reader { b: body };
    if r.take(8) != Some(MAGIC.as_slice()) {
        return Err("not a cache snapshot");
    }
    if u32::from_be_bytes(r.array().ok_or("short header")?) != VERSION {
        return Err("unknown version");
    }
    let saved_at = u64::from_be_bytes(r.array().ok_or("short header")?);
    let count = u32::from_be_bytes(r.array().ok_or("short header")?);
    // Each entry takes at least the 17 bytes read below.
    let mut entries = Vec::with_capacity(usize::try_from(count).unwrap_or(0).min(r.b.len() / 17));
    for _ in 0..count {
        let [flags] = r.array().ok_or("truncated")?;
        let ttl = u32::from_be_bytes(r.array().ok_or("truncated")?);
        let remaining = i64::from_be_bytes(r.array().ok_or("truncated")?);
        let len = u32::from_be_bytes(r.array().ok_or("truncated")?);
        let bytes = r
            .take(usize::try_from(len).map_err(|_| "bad length")?)
            .ok_or("truncated")?;
        let m = Message::from_vec(bytes).map_err(|_| "bad message")?;
        let q = m.queries.first().ok_or("no question")?;
        let key = Key {
            name: ruddi_common::dnsconfig::canonical_name(&q.name().to_ascii()),
            qtype: u16::from(q.query_type()),
            dnssec_ok: flags & 1 != 0,
            checking_disabled: flags & 2 != 0,
        };
        entries.push(Saved {
            key,
            answer: Answer {
                rcode: m.metadata.response_code,
                authentic: m.metadata.authentic_data,
                answers: m.answers,
                authorities: m.authorities,
                additionals: m.additionals,
            },
            remaining,
            ttl,
        });
    }
    if !r.b.is_empty() {
        return Err("trailing data");
    }
    Ok(Loaded { saved_at, entries })
}

/// Moves loaded entries into `cache`, aged by the time since the
/// snapshot. A clock that went backwards (not synchronised yet) counts as
/// no time passed, but then no entry is trusted for more than a minute.
pub fn restore(
    cache: &mut crate::cache::Cache,
    loaded: Loaded,
    now_unix: u64,
    now: Instant,
) -> usize {
    let (elapsed, cap) = match now_unix.checked_sub(loaded.saved_at) {
        Some(e) => (i64::try_from(e).unwrap_or(i64::MAX), i64::MAX),
        None => (0, 60),
    };
    let mut n = 0;
    for e in loaded.entries {
        let remaining = e.remaining.saturating_sub(elapsed).min(cap);
        let before = cache.len();
        cache.insert_for(e.key, e.answer, e.ttl, remaining, now);
        if cache.len() > before {
            n += 1;
        }
    }
    n
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::cache::Cache;
    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};
    use std::time::Duration;

    fn entry(name: &str, ttl: u32, remaining: i64) -> Saved {
        Saved {
            key: Key {
                name: name.into(),
                qtype: 1,
                dnssec_ok: true,
                checking_disabled: false,
            },
            answer: Answer {
                rcode: ResponseCode::NoError,
                answers: vec![Record::from_rdata(
                    Name::from_ascii(format!("{name}.")).unwrap(),
                    ttl,
                    RData::A(A("192.0.2.7".parse().unwrap())),
                )],
                authorities: vec![],
                additionals: vec![],
                authentic: true,
            },
            remaining,
            ttl,
        }
    }

    #[test]
    fn round_trip_and_ageing() {
        let bytes = encode(
            &[entry("a.example", 300, 200), entry("b.example", 60, -10)],
            1000,
        );
        let loaded = decode(&bytes).unwrap();
        assert_eq!(loaded.saved_at, 1000);
        assert_eq!(loaded.entries.len(), 2);
        assert!(loaded.entries[0].key.dnssec_ok);
        assert!(loaded.entries[0].answer.authentic);

        let mut c = Cache::new(10);
        c.set_keep_stale(true);
        let now = Instant::now() + Duration::from_secs(10_000);
        assert_eq!(restore(&mut c, loaded, 1100, now), 2);
        let k = |n: &str| Key {
            name: n.into(),
            qtype: 1,
            dnssec_ok: true,
            checking_disabled: false,
        };
        assert_eq!(
            c.get(&k("a.example"), now).unwrap().answer.answers[0].ttl,
            100
        );
        assert!(c.get(&k("b.example"), now).is_none());
        assert!(c.get_stale(&k("b.example"), now).is_some());
    }

    #[test]
    fn clock_behind_trusts_entries_for_a_minute_only() {
        let bytes = encode(&[entry("a.example", 3600, 3000)], 5000);
        let mut c = Cache::new(10);
        let now = Instant::now() + Duration::from_secs(10_000);
        restore(&mut c, decode(&bytes).unwrap(), 4000, now);
        let k = Key {
            name: "a.example".into(),
            qtype: 1,
            dnssec_ok: true,
            checking_disabled: false,
        };
        assert!(c.get(&k, now + Duration::from_secs(59)).is_some());
        assert!(c.get(&k, now + Duration::from_secs(61)).is_none());
    }

    #[test]
    fn damage_is_refused() {
        let good = encode(&[entry("a.example", 300, 200)], 1);
        assert!(decode(&good).is_ok());
        let mut flipped = good.clone();
        flipped[30] ^= 1;
        assert_eq!(decode(&flipped).unwrap_err(), "checksum mismatch");
        assert!(decode(&good[..good.len() - 3]).is_err());
        assert!(decode(b"").is_err());
        let mut wrong = encode(&[], 1);
        wrong[0] = b'X';
        let n = wrong.len() - 8;
        let sum = fnv1a(&wrong[..n]).to_be_bytes();
        wrong[n..].copy_from_slice(&sum);
        assert_eq!(decode(&wrong).unwrap_err(), "not a cache snapshot");
    }
}
