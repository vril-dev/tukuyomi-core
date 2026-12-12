//! The thread that follows the choice of the reputation store while the proxy runs.
//!
//! Once a second it looks at `current` (see `store`). When the list that it names is not the one in use, the thread
//! reads the choice once (`Store::attempt`), outside every lock, and puts the table in use at once
//! (`Reputation::replace`), so a request is asked about the old table or the new one and never about a part of either.
//! The list that was read is the one that the record named, checked by its digest; if the choice moved meanwhile, the
//! next look finds the new one. When `current` names the list in use again (an import of the same list writes it
//! again), only the time that the list was last confirmed changes, which is what the age of the list is.
//!
//! A look reads once and does not wait to read again: a command that puts a list in is at work for a moment, and a
//! look that fails because of it is followed by one that does not. So a failure (the directory is not as it is to be,
//! the record is broken, the chosen list is missing or does not read) is only noted when it is first seen, and is
//! counted and written as one line (`reputation: <sentence>`) when the next look finds the same failure, about the
//! same list and with the same sentence. It leaves the table in use as it is, and the proxy goes on with it, or with
//! no list if it has none: an error of the store never turns away everybody. A failure that was counted is not counted
//! or written again, and its list is not read again, before `RETRY` has passed, unless the store chooses another list,
//! which is read at the next look. The look at `current` is cheap, so it is made every second whatever failed before.
//!
//! The thread ends when nothing but itself holds the `Reputation` any more, as the thread that watches the shipper
//! does (see `log::ship`). The waits are on the clock that only goes forward.

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use super::table::ListError;
use super::{Reputation, Selection, Store};
use crate::log::Log;
use crate::rules::bundle::hex;

/// The time between two looks at `current`.
const LOOK: Duration = Duration::from_secs(1);
/// How long a failure that was counted is not counted and written again, and its list is not read again.
const RETRY: Duration = Duration::from_secs(30);
/// `current` is gone while a list is in use.
const LOST: &str = "the record of the chosen reputation list is gone from the reputation store";

/// Starts the thread that follows the choice of the store of `reputation`. A thread that cannot be started is an error:
/// the proxy would otherwise run with a list that never changes.
pub fn watch(reputation: &Arc<Reputation>, log: &Log) -> Result<(), &'static str> {
    let mut watcher = Watcher::new(Arc::clone(reputation), log.clone());
    thread::Builder::new()
        .name("reputation-watch".into())
        .spawn(move || watcher.run())
        .map(|_| ())
        .map_err(|_| "cannot start the thread that watches the reputation store")
}

/// A look that failed: what it was about, the list that failed or none for the store or its record, the sentence, and
/// when the same failure is counted and written again.
struct Failed {
    about: Option<[u8; 32]>,
    why: &'static str,
    until: Instant,
}

/// What one look found.
enum Looked {
    /// What is in use is what the store chose (or there is none of either).
    Same,
    /// The list that the store chose was put in use.
    Applied,
    /// Nothing to say: the list that failed is waiting for its retry, or the record was gone when the list was to be
    /// read.
    Waiting,
    /// The look failed: it was about this list, if it was about one, and this was the fault.
    Failed {
        about: Option<[u8; 32]>,
        why: ListError,
    },
}

struct Watcher {
    reputation: Arc<Reputation>,
    log: Log,
    /// The failure that was counted last, while it lasts.
    failed: Option<Failed>,
    /// The failure that the last look found, about what and with which sentence, until a look finds none: it is
    /// counted when the next look finds the same.
    seen: Option<(Option<[u8; 32]>, &'static str)>,
    /// The list in use was old when it was last known whether it is.
    old: bool,
}

impl Watcher {
    fn new(reputation: Arc<Reputation>, log: Log) -> Watcher {
        let old = Self::old_now(&reputation);
        Watcher {
            reputation,
            log,
            failed: None,
            seen: None,
            old,
        }
    }

    fn old_now(reputation: &Reputation) -> bool {
        reputation.standing(SystemTime::now()).stale == Some(true)
    }

    fn run(&mut self) {
        loop {
            thread::sleep(LOOK);
            if Arc::strong_count(&self.reputation) == 1 {
                return;
            }
            self.pass(Instant::now());
        }
    }

    /// One look at `now`, and what it makes known.
    fn pass(&mut self, now: Instant) {
        match self.look(now) {
            Looked::Same => {
                self.seen = None;
                if self.failed.take().is_some() {
                    self.log.line("reputation: the store is read again");
                }
            }
            Looked::Applied => {
                self.seen = None;
                self.failed = None;
            }
            Looked::Waiting => {}
            Looked::Failed { about, why } => self.fail(about, why, now),
        }
        // While it is not known whether the list is old (no list, or a clock before the time of its record), what
        // was last known stays.
        if let Some(old) = self.reputation.standing(SystemTime::now()).stale
            && old != self.old
        {
            self.old = old;
            self.log.line(if old {
                "reputation: list is old"
            } else {
                "reputation: list is not old"
            });
        }
    }

    fn look(&self, now: Instant) -> Looked {
        let failed = |about, why| Looked::Failed { about, why };
        let store = match Store::open(&self.reputation.dir) {
            Ok(store) => store,
            Err(why) => return failed(None, why),
        };
        let chosen = match store.peek() {
            Ok(chosen) => chosen,
            Err(why) => return failed(None, why),
        };
        let Some(chosen) = chosen else {
            // Nothing was ever put in; but a list in use has a record that is gone.
            return if self.reputation.sha256().is_some() {
                failed(
                    None,
                    ListError {
                        why: LOST,
                        line: None,
                    },
                )
            } else {
                Looked::Same
            };
        };
        if self.reputation.sha256() == Some(chosen.sha256) {
            self.reputation.confirm(chosen.sha256, chosen.written);
            return Looked::Same;
        }
        let waits = self
            .failed
            .as_ref()
            .is_some_and(|failed| failed.about == Some(chosen.sha256) && now < failed.until);
        if waits {
            return Looked::Waiting;
        }
        // The list is read outside every lock, once.
        match store.attempt() {
            Ok(Selection::Chosen(read)) if self.reputation.sha256() == Some(read.sha256) => {
                self.reputation.confirm(read.sha256, read.checked);
                Looked::Same
            }
            Ok(Selection::Chosen(read)) => {
                let name = hex(&read.sha256);
                self.reputation
                    .replace(read.sha256, read.table, read.checked);
                self.log.line(&format!("reputation: list {name}"));
                Looked::Applied
            }
            Ok(Selection::Unchosen) => Looked::Waiting,
            Err(why) => failed(Some(chosen.sha256), why),
        }
    }

    /// Counts and writes a failed look when the look before found the same failure, unless that is the failure that was
    /// counted and written less than `RETRY` ago.
    fn fail(&mut self, about: Option<[u8; 32]>, why: ListError, now: Instant) {
        let this = Some((about, why.why));
        if self.seen != this {
            self.seen = this;
            return;
        }
        let again = self.failed.as_ref().is_some_and(|failed| {
            failed.about == about && failed.why == why.why && now < failed.until
        });
        if again {
            return;
        }
        self.failed = Some(Failed {
            about,
            why: why.why,
            until: now.checked_add(RETRY).unwrap_or(now),
        });
        self.reputation.reload_errors.add();
        self.log.line(&format!("reputation: {why}"));
    }
}

#[cfg(test)]
mod tests;
