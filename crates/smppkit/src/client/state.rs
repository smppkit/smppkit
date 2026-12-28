//! Connection state of a session, and the delays between two reconnections.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use super::ClientError;

/// State of the connection of a [`Session`](super::Session), see
/// [`Session::state`](super::Session::state).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ConnectionState {
    /// Connected and bound.
    Connected,
    /// The connection is lost, and the session tries to connect and bind again.
    /// Only with [`Client::reconnecting`](super::Client::reconnecting).
    #[non_exhaustive]
    Reconnecting {
        /// How many attempts failed since the connection was lost.
        failed_attempts: u32,
        /// Why the last attempt failed. `None` before the first one ends.
        last_error: Option<Arc<ClientError>>,
    },
    /// The session is closed for good.
    Closed,
}

/// Follows the connection state of a session. Obtained from
/// [`Session::states`](super::Session::states).
pub struct StateReceiver {
    rx: watch::Receiver<ConnectionState>,
    ended: bool,
}

impl StateReceiver {
    pub(super) fn new(mut rx: watch::Receiver<ConnectionState>) -> Self {
        rx.mark_changed();
        Self { rx, ended: false }
    }

    /// Returns the current state the first time, then waits for each change.
    /// Returns `None` after [`ConnectionState::Closed`].
    ///
    /// Only the latest state is kept: an application that reads slowly can miss
    /// the ones in between.
    pub async fn recv(&mut self) -> Option<ConnectionState> {
        if self.ended || self.rx.changed().await.is_err() {
            return None;
        }
        let state = self.rx.borrow_and_update().clone();
        self.ended = matches!(state, ConnectionState::Closed);
        Some(state)
    }
}

/// Delays between two attempts: each one is twice the previous one, up to `max`.
pub(super) struct Backoff {
    min: Duration,
    max: Duration,
    next: Duration,
}

impl Backoff {
    pub(super) fn new(min: Duration, max: Duration) -> Self {
        // Never zero: it would try again without a break.
        let min = min.max(Duration::from_millis(1));
        Self {
            min,
            max: max.max(min),
            next: min,
        }
    }

    /// Next delay, shortened by up to a half at random, so that the clients of an
    /// SMSC that restarts do not all come back together.
    pub(super) fn next_delay(&mut self) -> Duration {
        let delay = self.next;
        self.next = delay.saturating_mul(2).min(self.max);
        // The standard library has no other source of random numbers.
        let random = u16::try_from(RandomState::new().hash_one(()) >> 48).unwrap_or(0);
        let half = delay / 2;
        delay - half.mul_f64(f64::from(random) / f64::from(u16::MAX))
    }

    /// Call it with how long the last session lasted. The delays start again from
    /// `min` after a stable session, but not after an SMSC that accepts the bind
    /// and disconnects at once.
    pub(super) fn session_lasted(&mut self, duration: Duration) {
        if duration >= self.max {
            self.next = self.min;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn secs(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    fn assert_delays(backoff: &mut Backoff, expected: &[u64]) {
        for &max in expected {
            let delay = backoff.next_delay();
            assert!(
                delay >= secs(max) / 2 && delay <= secs(max),
                "{delay:?} for {max} s"
            );
        }
    }

    #[test]
    fn delays_double_up_to_the_maximum() {
        let mut backoff = Backoff::new(secs(1), secs(10));
        assert_delays(&mut backoff, &[1, 2, 4, 8, 10, 10]);
        backoff.session_lasted(secs(10) - Duration::from_nanos(1));
        assert_delays(&mut backoff, &[10]);
        backoff.session_lasted(secs(10));
        assert_delays(&mut backoff, &[1, 2]);
    }

    #[test]
    fn delays_are_random() {
        let delays: Vec<_> = (0..20)
            .map(|_| Backoff::new(secs(60), secs(60)).next_delay())
            .collect();
        assert!(delays.iter().any(|d| *d != delays[0]), "{delays:?}");
    }

    #[test]
    fn extreme_delays() {
        assert!(Backoff::new(Duration::ZERO, Duration::ZERO).next_delay() > Duration::ZERO);
        // The maximum is never below the minimum.
        assert_delays(&mut Backoff::new(secs(5), secs(1)), &[5, 5]);
        let mut backoff = Backoff::new(Duration::MAX, Duration::MAX);
        backoff.next_delay();
        assert!(backoff.next_delay() >= Duration::MAX / 2);
    }
}
