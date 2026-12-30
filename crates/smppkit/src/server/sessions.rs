//! The accounts with a session: routing of messages, and limits.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;
use tokio::time::Instant;

use super::{BindRequest, Limits, Session, WhenFull, hash};

/// By `system_id`.
#[derive(Default)]
pub(super) struct Sessions(Mutex<HashMap<String, Account>>);

#[derive(Default)]
struct Account {
    /// The sessions, oldest first, those that wait for their bind response included.
    places: Vec<Place>,
    /// The sessions that can take messages. The one that took a message last is at
    /// the end.
    ready: Vec<Session>,
    throttle: Arc<Throttle>,
}

struct Place {
    id: u64,
    /// The sessions with the same key count together, see [`Limits::count_by`].
    key: u64,
    /// Tells the session to end.
    stop: Arc<Notify>,
}

impl Account {
    /// Makes sure that one more session with this key fits. `None` if it does not.
    fn make_room(&mut self, key: u64, limits: &Limits) -> Option<()> {
        let Some(max) = limits.max_sessions else {
            return Some(());
        };
        while self.places.iter().filter(|p| p.key == key).count() >= max {
            if limits.when_full == WhenFull::Refuse {
                return None;
            }
            // Nothing to close if `max` is 0.
            let oldest = self.places.iter().position(|p| p.key == key)?;
            let oldest = self.places.remove(oldest);
            self.ready.retain(|s| s.id() != oldest.id);
            oldest.stop.notify_one();
        }
        Some(())
    }
}

impl Sessions {
    fn accounts(&self) -> MutexGuard<'_, HashMap<String, Account>> {
        lock(&self.0)
    }

    /// Takes a place for the session `id`, which is not bound yet. `None` if the
    /// account is full, see [`WhenFull`].
    pub(super) fn reserve(
        self: &Arc<Self>,
        request: &BindRequest,
        id: u64,
        limits: &Limits,
    ) -> Option<Slot> {
        let now = Instant::now();
        let mut accounts = self.accounts();
        // An account that leaves is kept while its rate limit counts: binding again
        // must not reset it.
        accounts.retain(|_, a| !a.places.is_empty() || !a.throttle.is_full(now));

        let account = accounts.entry(request.system_id.clone()).or_default();
        let key = limits
            .count_by
            .unwrap_or_else(|| hash((request.bind_type, &request.password)));
        account.make_room(key, limits)?;

        let stop = Arc::new(Notify::new());
        account.places.push(Place {
            id,
            key,
            stop: Arc::clone(&stop),
        });
        account.throttle.set_rate(limits.messages_per_second, now);
        Some(Slot {
            sessions: Arc::clone(self),
            system_id: request.system_id.clone(),
            id,
            stop,
            throttle: Arc::clone(&account.throttle),
        })
    }

    /// Lets messages go to a session, once its bind response is sent.
    pub(super) fn add(&self, session: &Session) {
        if let Some(account) = self.accounts().get_mut(session.system_id()) {
            // Unless a newer session already took its place.
            if account.places.iter().any(|p| p.id == session.id()) {
                account.ready.push(session.clone());
            }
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
    stop: Arc<Notify>,
    pub(super) throttle: Arc<Throttle>,
}

impl Slot {
    /// Gives the place back, and stops new messages to the session. Can be called
    /// twice.
    pub(super) fn release(&self) {
        if let Some(account) = self.sessions.accounts().get_mut(&self.system_id) {
            account.places.retain(|p| p.id != self.id);
            account.ready.retain(|s| s.id() != self.id);
        }
    }

    /// Waits until a newer session takes this place, see [`WhenFull::CloseOldest`].
    pub(super) async fn taken(&self) {
        self.stop.notified().await;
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

    /// Whether one more request is allowed now. Counts its messages if so.
    ///
    /// Room for one message is enough, or a `submit_multi` above the rate would never
    /// pass. The next requests wait until the others are paid back.
    pub(super) fn allow(&self, now: Instant, messages: u32) -> bool {
        let mut bucket = lock(&self.0);
        let Some(bucket) = &mut *bucket else {
            return true;
        };
        bucket.refill(now);
        let allowed = bucket.tokens >= 1.0;
        if allowed {
            bucket.tokens -= f64::from(messages);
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
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Waker};
    use std::time::Duration;

    use super::*;
    use crate::codec::SmppVersion;
    use crate::server::BindType;

    const TX: BindType = BindType::Transmitter;
    const RX: BindType = BindType::Receiver;

    fn request(system_id: &str, bind_type: BindType, password: &str) -> BindRequest {
        BindRequest {
            peer_addr: ([127, 0, 0, 1], 1).into(),
            local_addr: ([127, 0, 0, 1], 2775).into(),
            bind_type,
            system_id: system_id.into(),
            password: password.into(),
            system_type: String::new(),
            version: SmppVersion::V3_4,
            addr_ton: 0,
            addr_npi: 0,
            address_range: String::new(),
            #[cfg(feature = "tls")]
            client_certificate: None,
        }
    }

    /// How many messages of 1000 pass at the same moment.
    fn burst(throttle: &Throttle, now: Instant) -> usize {
        (0..1000).filter(|_| throttle.allow(now, 1)).count()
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
        let reserve = |system_id, id| sessions.reserve(&request(system_id, TX, "pw"), id, &limits);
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

    /// Whether a newer session took this place.
    fn taken(slot: &Slot) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        pin!(slot.taken()).poll(&mut cx).is_ready()
    }

    /// By default, a bind is a type, a `system_id` and a password.
    #[test]
    fn what_counts_together() {
        let binds = [(TX, "pw"), (TX, "pw"), (RX, "pw"), (TX, "other")];
        // How many of these binds are accepted, for the same `system_id`.
        let accepted = |limits: Limits| {
            let sessions = Arc::new(Sessions::default());
            let slots: Vec<_> = (0..)
                .zip(binds)
                .filter_map(|(id, (bind_type, password))| {
                    sessions.reserve(&request("a", bind_type, password), id, &limits)
                })
                .collect();
            slots.len()
        };
        assert_eq!(accepted(Limits::new()), 4);
        assert_eq!(accepted(Limits::new().max_sessions(1)), 3);
        assert_eq!(accepted(Limits::new().max_sessions(1).count_by(())), 1);
        assert_eq!(accepted(Limits::new().max_sessions(3).count_by("key")), 3);
    }

    #[test]
    fn close_oldest() {
        let sessions = Arc::new(Sessions::default());
        let limits = Limits::new()
            .max_sessions(2)
            .when_full(WhenFull::CloseOldest);
        let reserve = |bind_type, id| {
            sessions
                .reserve(&request("a", bind_type, "pw"), id, &limits)
                .unwrap()
        };
        let rx = reserve(RX, 1);
        let first = reserve(TX, 2);
        let second = reserve(TX, 3);
        let third = reserve(TX, 4);
        // The oldest of the same type.
        assert_eq!(
            [&rx, &first, &second, &third].map(taken),
            [false, true, false, false]
        );
        // Its end does not free the place of another one.
        drop(first);
        let _fourth = reserve(TX, 5);
        assert_eq!([&rx, &second, &third].map(taken), [false, true, false]);

        let none = Limits::new()
            .max_sessions(0)
            .when_full(WhenFull::CloseOldest);
        assert!(
            sessions
                .reserve(&request("b", TX, "pw"), 6, &none)
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn binding_again_keeps_the_rate_limit() {
        let sessions = Arc::new(Sessions::default());
        let limits = Limits::new().messages_per_second(5);
        for expected in [5, 0] {
            let slot = sessions
                .reserve(&request("a", TX, "pw"), 1, &limits)
                .unwrap();
            assert_eq!(burst(&slot.throttle, Instant::now()), expected);
        }
        // Forgotten once it does not matter any more.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let _other = sessions
            .reserve(&request("b", TX, "pw"), 2, &limits)
            .unwrap();
        assert_eq!(sessions.accounts().len(), 1);
    }

    /// A request with several messages passes, then the next ones wait for all of them.
    #[test]
    fn several_messages_at_once() {
        let throttle = Throttle::default();
        let start = Instant::now();
        throttle.set_rate(Some(10), start);
        let after = |ms| start + Duration::from_millis(ms);
        assert!(throttle.allow(start, 25));
        // 15 messages too many, then room for one: 1.6 seconds.
        assert!(!throttle.allow(after(1550), 1));
        assert!(!throttle.is_full(after(1550)));
        assert!(throttle.allow(after(1650), 1));
    }
}
