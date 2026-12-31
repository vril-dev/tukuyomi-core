//! The checks of a password that are computed at once.
//!
//! A check of a password computes a hash of 600000 rounds, which takes a core for a tenth of a second or more, and the
//! admin process shares the cores with the proxy. At most `MOST` checks run at once, and up to `WAITING` more wait at most
//! `WAIT` for a place. A check that comes when that many wait, or that gets no place in time, is not made. The checks that
//! wait get their places in no fixed order. They wait on the threads of the requests, not on the thread of the runtime,
//! and are fewer than the connections that the process serves, so the other requests go on.

use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Duration;

/// The checks that run at once, the ones that wait, and how long they wait.
pub(super) const MOST: usize = 2;
pub(super) const WAITING: usize = 8;
pub(super) const WAIT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct State {
    running: usize,
    waiting: usize,
}

/// The places for the checks.
pub(super) struct Checks {
    state: Mutex<State>,
    /// A place is free.
    freed: Condvar,
    wait: Duration,
}

/// A place, which is free again when this is dropped.
pub(super) struct Seat<'a>(&'a Checks);

impl Checks {
    /// The places, none of them taken; a check waits at most `wait` for one.
    pub(super) fn new(wait: Duration) -> Checks {
        Checks {
            state: Mutex::new(State::default()),
            freed: Condvar::new(),
            wait,
        }
    }

    /// A place for a check, waited for if there is none now. None: too many wait already, or the time has passed.
    pub(super) fn take(&self) -> Option<Seat<'_>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.running >= MOST {
            if state.waiting >= WAITING {
                return None;
            }
            state.waiting += 1;
            (state, _) = self
                .freed
                .wait_timeout_while(state, self.wait, |state| state.running >= MOST)
                .unwrap_or_else(PoisonError::into_inner);
            state.waiting -= 1;
            if state.running >= MOST {
                return None;
            }
        }
        state.running += 1;
        Some(Seat(self))
    }

    /// Runs `then` with as many checks waiting as may wait, for the tests of the module above.
    #[cfg(test)]
    pub(super) fn fill_the_wait(&self, then: &dyn Fn()) {
        let count = |change: fn(&mut usize)| {
            change(
                &mut self
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .waiting,
            );
        };
        count(|waiting| *waiting += WAITING);
        then();
        count(|waiting| *waiting -= WAITING);
    }
}

impl Drop for Seat<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.running -= 1;
        self.0.freed.notify_one();
    }
}

#[cfg(test)]
mod tests;
