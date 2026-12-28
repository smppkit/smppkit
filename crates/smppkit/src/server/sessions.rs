//! The bound sessions of each account, to route messages.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::Session;

/// By `system_id`, never an empty list. In a list, the session that took a message
/// last is at the end.
#[derive(Default)]
pub(super) struct Sessions(Mutex<HashMap<String, Vec<Session>>>);

impl Sessions {
    fn accounts(&self) -> MutexGuard<'_, HashMap<String, Vec<Session>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn add(&self, session: &Session) {
        self.accounts()
            .entry(session.system_id().to_owned())
            .or_default()
            .push(session.clone());
    }

    /// Without effect if the session is not there.
    pub(super) fn remove(&self, session: &Session) {
        let mut accounts = self.accounts();
        if let Some(sessions) = accounts.get_mut(session.system_id()) {
            sessions.retain(|s| s.id() != session.id());
            if sessions.is_empty() {
                accounts.remove(session.system_id());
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
        let sessions = accounts.get_mut(system_id)?;
        let index = sessions
            .iter()
            .position(|s| can_take(s) && s.link().has_room())
            .or_else(|| sessions.iter().position(can_take))?;
        let session = sessions.remove(index);
        sessions.push(session.clone());
        Some(session)
    }
}
