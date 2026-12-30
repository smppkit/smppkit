//! Rate limit of the messages sent, and the pauses that the SMSC causes.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::{self, Instant};

/// How late a message can be and still keep the schedule of the next ones. Timers have a precision of
/// one millisecond: without this, a high rate would never be reached.
const CATCH_UP: Duration = Duration::from_millis(2);

/// Decides when each message can leave. Kept across reconnections.
pub(super) struct Pacer {
    /// Held by the message that leaves next: the others wait in order.
    turn: tokio::sync::Mutex<()>,
    /// When the next message can leave.
    next: Mutex<Instant>,
    /// Time between two messages. Zero without a limit.
    interval: Duration,
    /// How long to stop after `ESME_RTHROTTLED`, and at most when the SMSC is
    /// congested.
    pause: Duration,
}

impl Pacer {
    /// A rate of 0 counts as 1.
    pub(super) fn new(messages_per_second: Option<u32>, pause: Duration) -> Self {
        let interval = messages_per_second.map_or(0, |rate| {
            // Rounded up, so as not to exceed the rate.
            1_000_000_000_u64.div_ceil(u64::from(rate.max(1)))
        });
        Self {
            turn: tokio::sync::Mutex::new(()),
            next: Mutex::new(Instant::now()),
            interval: Duration::from_nanos(interval),
            pause,
        }
    }

    /// Waits until one more request can leave, with this number of messages. The next
    /// one waits longer after several messages. A caller that gives up takes no
    /// place in the schedule.
    pub(super) async fn wait(&self, messages: u32) {
        let _turn = self.turn.lock().await;
        while let Err(next) = self.try_take(messages) {
            // Checked again after: a pause may have started.
            time::sleep_until(next).await;
        }
    }

    /// Takes the next place in the schedule, or says when it comes.
    fn try_take(&self, messages: u32) -> Result<(), Instant> {
        let mut next = self.next();
        let now = Instant::now();
        if *next > now {
            return Err(*next);
        }
        // Idle time gives no right to go faster: the schedule starts again.
        let slot = if now - *next <= CATCH_UP { *next } else { now };
        *next = slot + self.interval * messages;
        Ok(())
    }

    /// The SMSC answered `ESME_RTHROTTLED`: stops for a while.
    pub(super) fn throttled(&self) {
        self.pause_for(self.pause);
    }

    /// The SMSC gave its `congestion_state`: slows down when it is above the best
    /// range, 80 to 90 (SMPP 5.0 §2.9). From a tenth of the pause at 91 to the whole
    /// pause at 100. Values above 100 are reserved.
    pub(super) fn congestion(&self, state: u8) {
        if let 91..=100 = state {
            self.pause_for(self.pause / 10 * u32::from(state - 90));
        }
    }

    fn pause_for(&self, pause: Duration) {
        let now = Instant::now();
        // A pause too long for the clock is no reason to panic.
        let resume = now.checked_add(pause).unwrap_or(now);
        let mut next = self.next();
        *next = (*next).max(resume);
    }

    fn next(&self) -> MutexGuard<'_, Instant> {
        self.next.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
