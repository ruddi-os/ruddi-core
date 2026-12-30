//! Per-client rate limit: a token bucket per client address, refilled at
//! `per_minute / 60` tokens a second, holding at most `per_minute` tokens.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;

/// Clients tracked at most; beyond that, idle (full) buckets are dropped.
const MAX_CLIENTS: usize = 8192;

#[derive(Debug)]
pub struct RateLimiter {
    per_minute: u32,
    buckets: HashMap<IpAddr, Bucket>,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl RateLimiter {
    pub fn new(per_minute: u32) -> Self {
        Self {
            per_minute,
            buckets: HashMap::new(),
        }
    }

    pub fn set_limit(&mut self, per_minute: u32) {
        if per_minute != self.per_minute {
            self.per_minute = per_minute;
            self.buckets.clear();
        }
    }

    /// `true` if the client may send this query.
    pub fn allow(&mut self, client: IpAddr, now: Instant) -> bool {
        if self.per_minute == 0 {
            return true;
        }
        let cap = f64::from(self.per_minute);
        let rate = cap / 60.0;
        if self.buckets.len() >= MAX_CLIENTS && !self.buckets.contains_key(&client) {
            self.prune(now, cap, rate);
        }
        let b = self.buckets.entry(client).or_insert(Bucket {
            tokens: cap,
            last: now,
        });
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * rate).min(cap);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn prune(&mut self, now: Instant, cap: f64, rate: f64) {
        self.buckets.retain(|_, b| {
            let refilled = b.tokens + now.saturating_duration_since(b.last).as_secs_f64() * rate;
            refilled < cap
        });
        if self.buckets.len() >= MAX_CLIENTS {
            // Everyone is busy: start over rather than grow without bound.
            self.buckets.clear();
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn limits_and_refills() {
        let mut r = RateLimiter::new(60); // one per second, burst 60
        let c: IpAddr = "192.168.1.5".parse().unwrap();
        let t = Instant::now();
        for _ in 0..60 {
            assert!(r.allow(c, t));
        }
        assert!(!r.allow(c, t));
        assert!(r.allow(c, t + Duration::from_secs(1)));
        assert!(!r.allow(c, t + Duration::from_secs(1)));
        let other: IpAddr = "192.168.1.6".parse().unwrap();
        assert!(r.allow(other, t), "limits are per client");
    }

    #[test]
    fn zero_means_no_limit() {
        let mut r = RateLimiter::new(0);
        let c: IpAddr = "10.0.0.1".parse().unwrap();
        let t = Instant::now();
        assert!((0..10_000).all(|_| r.allow(c, t)));
    }
}
