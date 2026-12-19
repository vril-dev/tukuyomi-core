//! What the observations say, as the notification process takes it: the three states that it watches, and the notices
//! that their changes make.
//!
//! There are three, each of its own. The status of the proxy is `normal`, `starting`, `stopping` or `unreadable`; the
//! inspection is `up` or `down`; and the refusals in the window are `quiet`, `active` or `escalated`. A first
//! observation says only what is wrong: all well says nothing. The confirmed state is changed by an observation and by
//! nothing that happens to a notice after it (a notice that is lost does not give the state back).
//!
//! The status is `unreadable` after two observations that failed in a row, whatever made them fail; an observation
//! that fails once breaks the count of the refusals (the window is thrown away) and does not say anything yet. The
//! inspection is `up` or `down` only on an observation that read both pages and found them agree; the other
//! observations leave it as it was, so that a proxy that cannot be read does not make the inspection come back.
//!
//! The refusals are the increases of the counters, one window of `window_ms / 10000` increases, a new one at every
//! observation that reads. The first observation that reads is only a base, and an increase that cannot be known (a
//! proxy that started again, a counter that went back, a series that came or went) is a new base and a window to build
//! again, and in the meantime nothing is said, neither a recovery nor a repeat. A missed round is no increase of 0: it
//! is a new base as well (`skipped`).
//!
//! A change of state is a notice at once. The same state again is a notice only for what is wrong, and only when
//! `cooldown` is over since the last notice of the kind that went in the queue; the queue says whether it took the
//! notice (`queued`), and what it did not take starts nothing.

use std::collections::VecDeque;
use std::time::Duration;

use tokio::time::Instant;

use super::sample::{Counters, Observed};
use super::webhook::{Counts, Kind, Notice, State};

/// The time between two observations, and what a window is made of.
pub(super) const STEP_MS: u64 = 10_000;
/// The observations in a row that fail before the status is `unreadable`.
const FAILURES: u8 = 2;

/// The numbers of the file of the configuration that the states are judged by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Judge {
    /// The increases that a window is made of.
    pub(super) steps: usize,
    pub(super) active: u64,
    pub(super) escalated: u64,
    pub(super) cooldown: Duration,
}

/// The counters that the last observation that read had, and the time that the proxy started.
#[derive(Clone, Copy, Debug)]
struct Base {
    start: u64,
    counters: Counters,
}

/// The states that are known now, for the file of the state: each is `None` before it is known or while it cannot be
/// said.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct View {
    pub(super) status: Option<State>,
    pub(super) inspector: Option<State>,
    pub(super) refusals: Option<State>,
}

pub(super) struct Engine {
    judge: Judge,
    /// The observations in a row that did not read.
    failures: u8,
    status: Option<State>,
    inspector: Option<State>,
    alert: State,
    base: Option<Base>,
    window: VecDeque<u64>,
    /// When the last notice of each of the three kinds went into the queue: the state that it said is not the state
    /// of now when the state has changed since, and then there is none.
    queued: [Option<Instant>; 3],
}

/// The place of a kind in the times of the notices (the test notice is not of the engine).
fn slot(kind: Kind) -> Option<usize> {
    match kind {
        Kind::Status => Some(0),
        Kind::Inspector => Some(1),
        Kind::Refusals => Some(2),
        Kind::Test => None,
    }
}

impl Engine {
    pub(super) fn new(judge: Judge) -> Engine {
        Engine {
            judge,
            failures: 0,
            status: None,
            inspector: None,
            alert: State::Quiet,
            base: None,
            window: VecDeque::with_capacity(judge.steps),
            queued: [None; 3],
        }
    }

    /// What is known now. The inspection and the refusals are not said while the status is not `normal`: a state that
    /// was read before is not the state now.
    pub(super) fn view(&self) -> View {
        let normal = self.status == Some(State::Normal);
        View {
            status: self.status,
            inspector: self.inspector.filter(|_| normal),
            refusals: (normal && self.window.len() == self.judge.steps).then_some(self.alert),
        }
    }

    /// A round of observation that was not made: the next one that reads is a base, and the failures in a row are
    /// counted again.
    pub(super) fn skipped(&mut self) {
        self.failures = 0;
        self.rebase();
    }

    /// The notice of the kind went into the queue at `now`.
    pub(super) fn queued(&mut self, kind: Kind, now: Instant) {
        if let Some(at) = slot(kind) {
            self.queued[at] = Some(now);
        }
    }

    /// The state of `kind` is not what it was: what the last notice said is gone with it, and a notice that says
    /// the state as it is now does not wait for the cooldown of the one before.
    fn changed(&mut self, kind: Kind) {
        if let Some(at) = slot(kind) {
            self.queued[at] = None;
        }
    }

    /// Whether the notice that says the same again is due for `kind`.
    fn due(&self, kind: Kind, now: Instant) -> bool {
        slot(kind)
            .and_then(|at| self.queued[at])
            .is_none_or(|before| now.saturating_duration_since(before) >= self.judge.cooldown)
    }

    fn rebase(&mut self) {
        self.base = None;
        self.window.clear();
    }

    /// The observation `seen`, made at `now`, and the notices it makes, in the order status, inspection, refusals.
    pub(super) fn observe(&mut self, now: Instant, seen: Observed) -> Vec<Notice> {
        let mut notices = Vec::new();
        match seen {
            Observed::Unreadable => {
                self.failures = self.failures.saturating_add(1);
                self.rebase();
                if self.failures >= FAILURES {
                    self.status_is(State::Unreadable, now, &mut notices);
                }
            }
            Observed::Starting | Observed::Stopping => {
                self.failures = 0;
                self.rebase();
                let state = if seen == Observed::Starting {
                    State::Starting
                } else {
                    State::Stopping
                };
                self.status_is(state, now, &mut notices);
            }
            Observed::Normal {
                start,
                up,
                counters,
            } => {
                self.failures = 0;
                self.status_is(State::Normal, now, &mut notices);
                self.inspection_is(if up { State::Up } else { State::Down }, now, &mut notices);
                self.count(start, counters, now, &mut notices);
            }
        }
        notices
    }

    /// The status is `state` now.
    fn status_is(&mut self, state: State, now: Instant, notices: &mut Vec<Notice>) {
        let before = self.status.replace(state);
        let repeat = before == Some(state);
        if !repeat {
            self.changed(Kind::Status);
        }
        // What is all well is not said: not at the first look, not as a change into `normal` from `normal`.
        let wanted = if repeat {
            state != State::Normal && self.due(Kind::Status, now)
        } else {
            true
        };
        if wanted {
            notices.extend(Notice::new(Kind::Status, before, state, repeat, None));
        }
    }

    /// The inspection is `state` now (it is read only with a status that is normal).
    fn inspection_is(&mut self, state: State, now: Instant, notices: &mut Vec<Notice>) {
        let before = self.inspector.replace(state);
        let repeat = before == Some(state);
        if !repeat {
            self.changed(Kind::Inspector);
        }
        let wanted = if repeat {
            state == State::Down && self.due(Kind::Inspector, now)
        } else {
            true
        };
        if wanted {
            notices.extend(Notice::new(Kind::Inspector, before, state, repeat, None));
        }
    }

    /// The counters of an observation that read: the window, and the alert that it makes.
    fn count(&mut self, start: u64, counters: Counters, now: Instant, notices: &mut Vec<Notice>) {
        let base = self.base.replace(Base { start, counters });
        let Some(base) = base else {
            self.window.clear();
            return;
        };
        // The increase of each counter: a counter that is less than it was, or a series that came or went, is not
        // an increase that can be known, and the base is new.
        let reputation = match (counters.reputation, base.counters.reputation) {
            (Some(now), Some(before)) => now.checked_sub(before),
            (None, None) => Some(0),
            _ => None,
        };
        let parts = [
            counters.block.checked_sub(base.counters.block),
            counters.access.checked_sub(base.counters.access),
            counters.rate_limit.checked_sub(base.counters.rate_limit),
            reputation,
        ];
        if base.start != start || parts.iter().any(Option::is_none) {
            self.window.clear();
            return;
        }
        let increase = parts
            .into_iter()
            .flatten()
            .fold(0u64, |sum, part| sum.saturating_add(part));
        if self.window.len() == self.judge.steps {
            self.window.pop_front();
        }
        self.window.push_back(increase);
        if self.window.len() < self.judge.steps {
            return;
        }
        let count = self
            .window
            .iter()
            .fold(0u64, |sum, n| sum.saturating_add(*n));
        let judged = if count < self.judge.active {
            State::Quiet
        } else if count < self.judge.escalated {
            State::Active
        } else {
            State::Escalated
        };
        let before = std::mem::replace(&mut self.alert, judged);
        let repeat = before == judged;
        if !repeat {
            self.changed(Kind::Refusals);
        }
        let said = match (before, judged) {
            (State::Quiet, State::Quiet) => false,
            _ if repeat => self.due(Kind::Refusals, now),
            _ => true,
        };
        if said {
            let counts = Counts {
                window_ms: STEP_MS * self.judge.steps as u64,
                count,
                active: self.judge.active,
                escalated: self.judge.escalated,
            };
            notices.extend(Notice::new(
                Kind::Refusals,
                Some(before),
                judged,
                repeat,
                Some(counts),
            ));
        }
    }
}

#[cfg(test)]
mod tests;
