//! The notices that wait to be sent, and the one that is being sent.
//!
//! At most 32 wait, and one is the one that is being sent (or waits for its next attempt: it is one event for all its
//! attempts). An event is sent at most 3 times (the first, one second after a failure that can pass, five seconds
//! after another), each attempt takes at most 10 seconds, and no attempt begins and no wait for one goes on after 300
//! seconds since the event was made: what is older is thrown away, and counted. Nothing is kept for the next run of
//! the process.
//!
//! The queue is made so that what is wrong is not lost for what is said again. A change of state is always taken, and
//! when the queue is full it takes the place of the oldest repeat, or, with no repeat, of the oldest change; the repeats
//! of the same kind that wait are thrown away when a change of the kind is seen (`supersede`, which is done whether the
//! notice of the change can be made or not), since the state that they say is gone. A repeat is taken only if the queue has room, and not when the same state of the same kind waits or is being
//! sent. The one that is being sent is never taken back for a full queue.
//!
//! What failed for good, and what was thrown away, are counted (`failed` and `dropped`, saturating): an event that
//! failed in each of its attempts is one in `failed`, and an event that was never sent is one in `dropped`. The
//! result of the last event that was settled, and when, is kept for the state file.

use std::collections::VecDeque;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;

use super::super::Fault;
use super::webhook::{Kind, Notice};

/// The most events that wait.
pub(super) const WAITING_MOST: usize = 32;
/// The waits after the first failure of an event and after the second: an event is tried one time more than it has
/// waits, that is 3 times, and the failure after the last wait ends it.
const RETRY_AFTER: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(5)];
/// The time of one attempt, and the life of an event.
pub(super) const ATTEMPT_TIME: Duration = Duration::from_secs(10);
const LIFE: Duration = Duration::from_secs(300);

/// A notice, its body (made once: every attempt sends these bytes), and how far it has got.
struct Event {
    notice: Notice,
    body: Bytes,
    created: Instant,
    /// The attempts that were made.
    attempts: u8,
    /// The time before which the next attempt does not begin.
    not_before: Instant,
}

/// The one that is being sent, or waits for its next attempt.
struct Current {
    event: Event,
    sending: bool,
}

/// What an attempt is for.
pub(super) struct Attempt {
    pub(super) body: Bytes,
    /// The time by which the attempt is over: its own 10 seconds, or the end of the life of the event.
    pub(super) deadline: Instant,
}

/// How the last event that was settled ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Settled {
    pub(super) at_ms: u64,
    /// `None`: it was delivered.
    pub(super) fault: Option<Fault>,
}

pub(super) struct Queue {
    waiting: VecDeque<Event>,
    current: Option<Current>,
    stopping: bool,
    pub(super) failed: u64,
    pub(super) dropped: u64,
    pub(super) last: Option<Settled>,
}

/// Whether a fault is one that may pass: the lookup, the connection, the time, and the answers 408, 429 and 5xx.
fn retryable(fault: Fault) -> bool {
    match fault {
        Fault::Dns | Fault::Connect | Fault::Timeout => true,
        Fault::Http(status) => status == 408 || status == 429 || (500..=599).contains(&status),
        Fault::Address | Fault::Tls | Fault::InvalidResponse | Fault::Local => false,
    }
}

impl Queue {
    pub(super) fn new() -> Queue {
        Queue {
            waiting: VecDeque::new(),
            current: None,
            stopping: false,
            failed: 0,
            dropped: 0,
            last: None,
        }
    }

    /// The events that wait, the one being sent not among them.
    pub(super) fn waiting(&self) -> usize {
        self.waiting.len()
    }

    fn drop_one(&mut self) {
        self.dropped = self.dropped.saturating_add(1);
    }

    fn expired(event: &Event, now: Instant) -> bool {
        now.saturating_duration_since(event.created) >= LIFE
    }

    /// The state of `kind` has changed: the repeats of it that wait say a state that is gone, and are thrown away. This
    /// is done for every change that is seen, whether the notice of it can be made or not.
    pub(super) fn supersede(&mut self, kind: Kind) {
        let before = self.waiting.len();
        self.waiting
            .retain(|event| !(event.notice.kind() == kind && event.notice.repeat()));
        for _ in self.waiting.len()..before {
            self.drop_one();
        }
    }

    /// Takes the notice with its body if the rules above allow it. `false`: it was not taken, which a repeat may be,
    /// and the one that asked starts no cooldown from it.
    pub(super) fn push(&mut self, notice: Notice, body: Bytes, now: Instant) -> bool {
        if self.stopping {
            return false;
        }
        self.expire(now);
        let (kind, state) = (notice.kind(), notice.state());
        if notice.repeat() {
            let same = |other: &Notice| other.kind() == kind && other.state() == state;
            let pending = self.waiting.iter().any(|event| same(&event.notice))
                || self.current.as_ref().is_some_and(|c| same(&c.event.notice));
            if pending {
                return false;
            }
        }
        if self.waiting.len() >= WAITING_MOST {
            if notice.repeat() {
                self.drop_one();
                return false;
            }
            let oldest_repeat = self.waiting.iter().position(|event| event.notice.repeat());
            self.waiting.remove(oldest_repeat.unwrap_or(0));
            self.drop_one();
        }
        self.waiting.push_back(Event {
            notice,
            body,
            created: now,
            attempts: 0,
            not_before: now,
        });
        true
    }

    /// Throws away what has lived its 300 seconds: the events that wait, and the one that waits for its next attempt.
    fn expire(&mut self, now: Instant) {
        let before = self.waiting.len();
        self.waiting.retain(|event| !Queue::expired(event, now));
        for _ in self.waiting.len()..before {
            self.drop_one();
        }
        if self
            .current
            .as_ref()
            .is_some_and(|c| !c.sending && Queue::expired(&c.event, now))
        {
            self.current = None;
            self.drop_one();
        }
    }

    /// The attempt to make now, if there is one: the one that waits for its next, if its time is come, or the first
    /// that waits.
    pub(super) fn due(&mut self, now: Instant) -> Option<Attempt> {
        if self.stopping {
            return None;
        }
        self.expire(now);
        if self.current.is_none() {
            let event = self.waiting.pop_front()?;
            self.current = Some(Current {
                event,
                sending: false,
            });
        }
        let current = self.current.as_mut()?;
        if current.sending || now < current.event.not_before {
            return None;
        }
        current.sending = true;
        Some(Attempt {
            body: current.event.body.clone(),
            deadline: (now + ATTEMPT_TIME).min(current.event.created + LIFE),
        })
    }

    /// The time at which the queue needs to be looked at again, if it does not wait for an attempt that is running: the
    /// next attempt of the one that waits for it, or the end of the life of one that waits.
    pub(super) fn wake(&self) -> Option<Instant> {
        let ends = self.waiting.iter().map(|event| event.created + LIFE);
        let current = self
            .current
            .as_ref()
            .filter(|c| !c.sending)
            .map(|c| c.event.not_before.min(c.event.created + LIFE));
        ends.chain(current).min()
    }

    /// The result of the attempt that was running, settled at the second `at_ms` of the clock.
    pub(super) fn finished(&mut self, result: Result<u16, Fault>, now: Instant, at_ms: u64) {
        let Some(mut current) = self.current.take() else {
            return;
        };
        current.sending = false;
        match result {
            Ok(_) => {
                self.last = Some(Settled { at_ms, fault: None });
            }
            Err(fault) => {
                current.event.attempts += 1;
                // The wait that follows this failure, if the event has one left that ends before its life does.
                let wait = RETRY_AFTER
                    .get(usize::from(current.event.attempts) - 1)
                    .copied()
                    .filter(|wait| now + *wait < current.event.created + LIFE);
                match wait {
                    Some(wait) if !self.stopping && retryable(fault) => {
                        current.event.not_before = now + wait;
                        self.current = Some(current);
                    }
                    _ => {
                        self.failed = self.failed.saturating_add(1);
                        self.last = Some(Settled {
                            at_ms,
                            fault: Some(fault),
                        });
                    }
                }
            }
        }
    }

    /// The body of an event could not be made: it is not sent, and it is a failure.
    pub(super) fn unmade(&mut self, at_ms: u64) {
        self.failed = self.failed.saturating_add(1);
        self.last = Some(Settled {
            at_ms,
            fault: Some(Fault::Local),
        });
    }

    /// The process stops: what waits is thrown away and counted, nothing new is taken, and the attempt that runs
    /// is left to end (`finished`, which does not try again, or `abandoned`).
    pub(super) fn stop(&mut self) {
        self.stopping = true;
        for _ in 0..self.waiting.len() {
            self.drop_one();
        }
        self.waiting.clear();
        if self.current.as_ref().is_some_and(|c| !c.sending) {
            self.current = None;
            self.drop_one();
        }
    }

    /// Whether an attempt runs.
    #[cfg(test)]
    pub(super) fn sending(&self) -> bool {
        self.current.as_ref().is_some_and(|c| c.sending)
    }

    /// The attempt that ran is cut off at the end of the time that it was given (a stop that did not wait for it any
    /// longer): the event is a failure whose end is not known.
    pub(super) fn abandoned(&mut self, at_ms: u64) {
        if self.current.take().is_some() {
            self.failed = self.failed.saturating_add(1);
            self.last = Some(Settled {
                at_ms,
                fault: Some(Fault::Timeout),
            });
        }
    }
}

#[cfg(test)]
mod tests;
