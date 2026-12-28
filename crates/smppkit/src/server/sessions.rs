//! The accounts with a session: routing of messages, and limits.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::time::Instant;

use super::{Limits, Session};

/// By `system_id`.
#[derive(Default)]
pub(super) struct Sessions(Mutex<HashMap<String, Account>>);

#[derive(Default)]
struct Account {
    /// Ids of the sessions, those that wait for their bind response included.
    slots: Vec<u64>,
    /// The sessions that can take messages. The one that took a message last is at
    /// the end.
    ready: Vec<Session>,
    throttle: Arc<Throttle>,
}

impl Sessions {
    fn accounts(&self) -> MutexGuard<'_, HashMap<String, Account>> {
        lock(&self.0)
    }

    /// Takes a place for the session `id`, which is not bound yet. `None` if the
    /// account already has [`Limits::max_sessions`].
    pub(super) fn reserve(
        self: &Arc<Self>,
        system_id: &str,
        id: u64,
        limits: &Limits,
    ) -> Option<Slot> {
        let now = Instant::now();
        let mut accounts = self.accounts();
        // An account that leaves is kept while its rate limit counts: binding again
        // must not reset it.
        accounts.retain(|_, a| !a.slots.is_empty() || !a.throttle.is_full(now));

        let account = accounts.entry(system_id.to_owned()).or_default();
        if limits
            .max_sessions
            .is_some_and(|max| account.slots.len() >= max)
        {
            return None;
        }
        account.slots.push(id);
        account.throttle.set_rate(limits.messages_per_second, now);
        Some(Slot {
            sessions: Arc::clone(self),
            system_id: system_id.to_owned(),
            id,
            throttle: Arc::clone(&account.throttle),
        })
    }

    /// Lets messages go to a session, once its bind response is sent.
    pub(super) fn add(&self, session: &Session) {
        if let Some(account) = self.accounts().get_mut(session.system_id()) {
            account.ready.push(session.clone());
        }
    }

    /// Picks a session of this account for one message, among those that `can_take`
    /// it. Each takes its turn, but one with a full window lets the others go first.
    pub(super) fn pick(
        &self,
        system_id: &str,
        can_take: impl Fn(&Session) -> bool,
    ) -> Option<Session> {
        let mut accounts = self.accounts();
        let sessions = &mut accounts.get_mut(system_id)?.ready;
        let index = sessions
            .iter()
            .position(|s| can_take(s) && s.link().has_room())
            .or_else(|| sessions.iter().position(can_take))?;
        let session = sessions.remove(index);
        sessions.push(session.clone());
        Some(session)
    }
}

/// The place of one session in its account, released when dropped.
pub(super) struct Slot {
    sessions: Arc<Sessions>,
    system_id: String,
    id: u64,
    pub(super) throttle: Arc<Throttle>,
}

impl Slot {
    /// Gives the place back, and stops new messages to the session. Can be called
    /// twice.
    pub(super) fn release(&self) {
        if let Some(account) = self.sessions.accounts().get_mut(&self.system_id) {
            account.slots.retain(|&id| id != self.id);
            account.ready.retain(|s| s.id() != self.id);
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.release();
    }
}

/// The rate limit of an account, shared by its sessions. A token bucket: a message
/// takes a token, and tokens come back at `rate` per second, up to `rate`.
#[derive(Default)]
pub(super) struct Throttle(Mutex<Option<Bucket>>);

struct Bucket {
    rate: f64,
    tokens: f64,
    updated: Instant,
}

impl Bucket {
    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.updated).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.rate);
        self.updated = now;
    }
}

impl Throttle {
    fn set_rate(&self, rate: Option<u32>, now: Instant) {
        let mut bucket = lock(&self.0);
        let Some(rate) = rate.map(f64::from) else {
            *bucket = None;
            return;
        };
        match &mut *bucket {
            Some(bucket) => {
                bucket.refill(now);
                bucket.rate = rate;
                bucket.tokens = bucket.tokens.min(rate);
            }
            None => {
                *bucket = Some(Bucket {
                    rate,
                    tokens: rate,
                    updated: now,
                });
            }
        }
    }

    /// Whether one more message is allowed now. Counts it if so.
    pub(super) fn allow(&self, now: Instant) -> bool {
        let mut bucket = lock(&self.0);
        let Some(bucket) = &mut *bucket else {
            return true;
        };
        bucket.refill(now);
        let allowed = bucket.tokens >= 1.0;
        if allowed {
            bucket.tokens -= 1.0;
        }
        allowed
    }

    /// Whether forgetting it changes nothing.
    fn is_full(&self, now: Instant) -> bool {
        lock(&self.0).as_mut().is_none_or(|bucket| {
            bucket.refill(now);
            bucket.tokens >= bucket.rate
        })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// How many messages of 1000 pass at the same moment.
    fn burst(throttle: &Throttle, now: Instant) -> usize {
        (0..1000).filter(|_| throttle.allow(now)).count()
    }

    #[test]
    fn rate_limit() {
        let start = Instant::now();
        let after = |ms| start + Duration::from_millis(ms);
        let throttle = Throttle::default();
        assert_eq!(burst(&throttle, start), 1000);

        throttle.set_rate(Some(10), start);
        assert_eq!(burst(&throttle, start), 10);
        assert_eq!(burst(&throttle, after(99)), 0);
        assert_eq!(burst(&throttle, after(101)), 1);
        assert_eq!(burst(&throttle, after(700)), 6);
        // Never more than one second of messages at once.
        assert_eq!(burst(&throttle, after(60_000)), 10);

        // Another bind changes the limit, without a new allowance.
        throttle.set_rate(Some(20), after(60_000));
        assert_eq!(burst(&throttle, after(60_000)), 0);
        assert_eq!(burst(&throttle, after(61_000)), 20);

        throttle.set_rate(Some(0), after(70_000));
        assert_eq!(burst(&throttle, after(80_000)), 0);
    }

    #[test]
    fn slots() {
        let sessions = Arc::new(Sessions::default());
        let limits = Limits::new().max_sessions(2);
        let reserve = |system_id, id| sessions.reserve(system_id, id, &limits);
        let first = reserve("a", 1).unwrap();
        let _second = reserve("a", 2).unwrap();
        assert!(reserve("a", 3).is_none());
        // Another account is not concerned.
        let _other = reserve("b", 4).unwrap();

        first.release();
        let _third = reserve("a", 5).unwrap();
        // Released once, not twice.
        drop(first);
        assert!(reserve("a", 6).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn binding_again_keeps_the_rate_limit() {
        let sessions = Arc::new(Sessions::default());
        let limits = Limits::new().messages_per_second(5);
        for expected in [5, 0] {
            let slot = sessions.reserve("a", 1, &limits).unwrap();
            assert_eq!(burst(&slot.throttle, Instant::now()), expected);
        }
        // Forgotten once it does not matter any more.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let _other = sessions.reserve("b", 2, &limits).unwrap();
        assert_eq!(sessions.accounts().len(), 1);
    }
}
