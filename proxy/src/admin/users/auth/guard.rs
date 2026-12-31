//! The counts of the login: the failures that lock, and the tries of a client.
//!
//! A client is an IPv4 address, or the /64 network of an IPv6 address, as for the rate limit of the proxy
//! (`policy::rate::Key`): the addresses of one network are as many as a person who has it wants.
//!
//! The wrong passwords of the logins are counted for a user and a client together, and the failures of what only a
//! person who has the password or a session can try for the user alone (see `auth`). The table of the first holds at
//! most `MAX_LOGINS` pairs, and the table of the tries at most `MAX_CLIENTS` clients. When one of them is full, a new
//! entry takes the place of the one whose last failure or try is the oldest, which starts again when it comes back: a
//! new client is never refused for the lack of room, so that nobody can keep the others from the login by filling a
//! table. The failures of a user alone are as many as there are users.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::policy::rate::Key;

/// The failures in a row that lock.
pub(super) const LOCK_AFTER: u32 = 5;
const LOCK_FOR: Duration = Duration::from_secs(15 * 60);
/// The most pairs of a user and a client whose wrong passwords are kept.
const MAX_LOGINS: usize = 4096;
/// The tries a client may make in `WINDOW`.
const TRIES: usize = 30;
const WINDOW: Duration = Duration::from_secs(60);
/// The most clients kept in the table.
const MAX_CLIENTS: usize = 4096;

#[derive(Default)]
struct Failures {
    count: u32,
    locked_until: Option<Instant>,
    /// The `changed` of the user when the failures were counted.
    changed: u64,
    /// When the last one was counted.
    last: Option<Instant>,
}

impl Failures {
    /// Whether they lock at `now` a user whose stored `changed` is the one given. Failures that were counted for an
    /// earlier `changed` do not count.
    fn lock(&self, changed: u64, now: Instant) -> bool {
        self.changed >= changed && self.locked_until.is_some_and(|until| now < until)
    }

    /// Counts a failure at `now` of a user whose stored `changed` is the one given. True: this failure locked, and
    /// there was no lock before.
    fn add(&mut self, changed: u64, now: Instant) -> bool {
        let changed_since = self.changed < changed;
        let was_locked = self.lock(changed, now);
        // A lock that has run out starts the count again, and so does a user who was changed since the failures
        // were counted.
        if changed_since || (!was_locked && self.locked_until.is_some()) {
            *self = Failures::default();
        }
        self.changed = self.changed.max(changed);
        self.count = self.count.saturating_add(1);
        self.last = Some(now);
        if self.count >= LOCK_AFTER {
            self.locked_until = Some(now + LOCK_FOR);
            return !was_locked;
        }
        false
    }
}

/// The limits of the login.
pub struct Guard {
    /// The failures of a user, whatever the client.
    users: Mutex<HashMap<String, Failures>>,
    /// The wrong passwords of the logins of a user from a client.
    logins: Mutex<HashMap<(Key, String), Failures>>,
    clients: Mutex<HashMap<Key, VecDeque<Instant>>>,
}

impl Guard {
    pub fn new() -> Guard {
        Guard {
            users: Mutex::new(HashMap::new()),
            logins: Mutex::new(HashMap::new()),
            clients: Mutex::new(HashMap::new()),
        }
    }

    /// Whether the client at `ip` may try at `now`; a try that is taken is counted.
    pub fn allow_client(&self, ip: IpAddr, now: Instant) -> bool {
        let client = Key::of(ip);
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        let recent = |tries: &VecDeque<Instant>| {
            tries
                .back()
                .is_some_and(|&last| now.saturating_duration_since(last) < WINDOW)
        };
        if !clients.contains_key(&client) && clients.len() >= MAX_CLIENTS {
            clients.retain(|_, tries| recent(tries));
            if clients.len() >= MAX_CLIENTS {
                let oldest = clients
                    .iter()
                    .min_by_key(|(_, tries)| tries.back().copied())
                    .map(|(&client, _)| client);
                if let Some(oldest) = oldest {
                    clients.remove(&oldest);
                }
            }
        }
        let tries = clients.entry(client).or_default();
        while tries
            .front()
            .is_some_and(|&first| now.saturating_duration_since(first) >= WINDOW)
        {
            tries.pop_front();
        }
        if tries.len() >= TRIES {
            return false;
        }
        tries.push_back(now);
        true
    }

    /// Whether the client at `ip` has used all its tries at `now`. Nothing is counted.
    pub fn exhausted(&self, ip: IpAddr, now: Instant) -> bool {
        self.clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&Key::of(ip))
            .is_some_and(|tries| {
                tries
                    .iter()
                    .filter(|&&at| now.saturating_duration_since(at) < WINDOW)
                    .count()
                    >= TRIES
            })
    }

    /// Whether the user `name`, whose stored `changed` is the one given, is locked at `now`, whatever the client.
    pub fn locked(&self, name: &str, changed: u64, now: Instant) -> bool {
        self.users
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .is_some_and(|failures| failures.lock(changed, now))
    }

    /// Counts a failure of the user `name`, whose stored `changed` is the one given, at `now`. True: this failure
    /// locked the user, which was not locked before.
    pub fn failed(&self, name: &str, changed: u64, now: Instant) -> bool {
        self.users
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(name.to_owned())
            .or_default()
            .add(changed, now)
    }

    /// The user `name` gave the second factor, or the password if it has none.
    pub fn succeeded(&self, name: &str) {
        self.users
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name);
    }

    /// Whether a login of the user `name` from the client at `ip` is refused at `now`: the user is locked for this
    /// client, or for every client.
    pub fn login_locked(&self, name: &str, ip: IpAddr, changed: u64, now: Instant) -> bool {
        self.locked(name, changed, now)
            || self
                .logins
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(Key::of(ip), name.to_owned()))
                .is_some_and(|failures| failures.lock(changed, now))
    }

    /// Counts a login of the user `name` from the client at `ip` that was refused at `now`. True: it locked the user
    /// for this client, for which it was not locked before. A login that was refused only because the user is locked
    /// for every client is not counted: the right password is refused then too, and the user would be locked for this
    /// client when that lock has ended.
    pub fn login_failed(&self, name: &str, ip: IpAddr, changed: u64, now: Instant) -> bool {
        let pair = (Key::of(ip), name.to_owned());
        let everywhere = self.locked(name, changed, now);
        let mut logins = self.logins.lock().unwrap_or_else(PoisonError::into_inner);
        let here = logins
            .get(&pair)
            .is_some_and(|failures| failures.lock(changed, now));
        if everywhere && !here {
            return false;
        }
        if !logins.contains_key(&pair) && logins.len() >= MAX_LOGINS {
            let oldest = logins
                .iter()
                .min_by_key(|(_, failures)| failures.last)
                .map(|(pair, _)| pair.clone());
            if let Some(oldest) = oldest {
                logins.remove(&oldest);
            }
        }
        logins.entry(pair).or_default().add(changed, now)
    }

    /// The right password of the user `name` came from the client at `ip`.
    pub fn login_passed(&self, name: &str, ip: IpAddr) {
        self.logins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(Key::of(ip), name.to_owned()));
    }
}

impl Default for Guard {
    fn default() -> Guard {
        Guard::new()
    }
}

#[cfg(test)]
mod tests;
