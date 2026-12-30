//! One connection to an upstream that outlives the query that opened it.
//!
//! A TLS handshake can take longer than a query may wait. On a Pi 1 the
//! first one after a start needs over a second of CPU, and a query has
//! `dns.upstream_timeout_ms` (1.8 s by default) for everything. So the
//! handshake runs in a task of its own: a query that gives up leaves it
//! running, and the next query finds the connection ready instead of
//! starting over, and failing the same way, every time.

use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use crate::upstream::UpstreamError;

/// A connection that is not up by then has failed.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

type Outcome<C> = Option<Result<C, UpstreamError>>;

enum State<C> {
    Empty,
    Connecting(watch::Receiver<Outcome<C>>),
    Ready(C),
}

/// The connection of one upstream: none, being opened, or open.
pub struct Slot<C> {
    state: Arc<Mutex<State<C>>>,
}

impl<C> Default for Slot<C> {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::Empty)),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<C: Clone + Send + Sync + 'static> Slot<C> {
    /// The open connection if `alive` says it is usable. Otherwise waits,
    /// until `deadline`, for the one being opened, and starts opening one
    /// with `connect` when none is. `true` when the connection is new to
    /// this query.
    pub async fn get<F, Fut>(
        &self,
        deadline: Instant,
        alive: impl Fn(&C) -> bool,
        connect: F,
    ) -> Result<(C, bool), UpstreamError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<C, UpstreamError>> + Send + 'static,
    {
        let mut rx = {
            let mut state = lock(&self.state);
            match &*state {
                State::Ready(c) if alive(c) => return Ok((c.clone(), false)),
                // A task that is gone without an outcome panicked: start over.
                State::Connecting(rx) if rx.has_changed().is_ok() => rx.clone(),
                _ => {
                    let (tx, rx) = watch::channel(None);
                    *state = State::Connecting(rx.clone());
                    let slot = Arc::clone(&self.state);
                    let opening = connect();
                    tokio::spawn(async move {
                        let outcome = tokio::time::timeout(CONNECT_TIMEOUT, opening)
                            .await
                            .unwrap_or(Err(UpstreamError::Timeout));
                        *lock(&slot) = match &outcome {
                            Ok(c) => State::Ready(c.clone()),
                            Err(_) => State::Empty,
                        };
                        let _ = tx.send(Some(outcome));
                    });
                    rx
                }
            }
        };
        let outcome = tokio::time::timeout_at(deadline, rx.wait_for(Option::is_some))
            .await
            .map_err(|_| UpstreamError::Timeout)?
            .map_err(|_| UpstreamError::Network("the connection task stopped".into()))?
            .clone();
        match outcome {
            Some(Ok(c)) => Ok((c, true)),
            Some(Err(e)) => Err(e),
            None => Err(UpstreamError::Timeout),
        }
    }

    /// Drops the open connection if `is_it` says it is the one.
    pub fn forget(&self, is_it: impl Fn(&C) -> bool) {
        let mut state = lock(&self.state);
        if matches!(&*state, State::Ready(c) if is_it(c)) {
            *state = State::Empty;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn soon(ms: u64) -> Instant {
        Instant::now() + Duration::from_millis(ms)
    }

    #[tokio::test]
    async fn a_slow_connection_is_kept_for_the_next_query() {
        let slot = Slot::<u32>::default();
        let opened = Arc::new(AtomicUsize::new(0));
        let open = |ms: u64| {
            let opened = Arc::clone(&opened);
            move || async move {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Ok(u32::try_from(opened.fetch_add(1, Ordering::SeqCst)).unwrap())
            }
        };
        // The first query gives up before the connection is up.
        let first = slot.get(soon(50), |_| true, open(300)).await;
        assert_eq!(first, Err(UpstreamError::Timeout));
        // One waiting for it gets it, and opens no second one.
        assert_eq!(slot.get(soon(1000), |_| true, open(0)).await, Ok((0, true)));
        assert_eq!(
            slot.get(soon(1000), |_| true, open(0)).await,
            Ok((0, false))
        );
        assert_eq!(opened.load(Ordering::SeqCst), 1);
        // A connection that is no longer usable is replaced.
        assert_eq!(
            slot.get(soon(1000), |_| false, open(0)).await,
            Ok((1, true))
        );
        slot.forget(|c| *c == 1);
        assert_eq!(slot.get(soon(1000), |_| true, open(0)).await, Ok((2, true)));
    }

    #[tokio::test]
    async fn a_failed_connection_is_tried_again() {
        let slot = Slot::<u32>::default();
        let down = || async { Err(UpstreamError::Network("refused".into())) };
        assert_eq!(
            slot.get(soon(1000), |_| true, down).await,
            Err(UpstreamError::Network("refused".into()))
        );
        let up = || async { Ok(7) };
        assert_eq!(slot.get(soon(1000), |_| true, up).await, Ok((7, true)));
    }
}
