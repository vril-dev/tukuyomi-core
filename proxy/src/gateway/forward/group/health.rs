//! What the checks of a group find out about its servers, and the tasks that make the checks.
//!
//! A group with `health` (see `config`) has one task for each of its servers. The task makes one check of the server
//! (`origin::probe`) every `interval` and puts the answer to the status that the group calls a pass (`judge`): a
//! server is found unhealthy when `fails` checks in a row fail, and healthy again when `passes` checks in a row pass.
//! A server that has not been checked yet is healthy, and so is every server for the time before the checks begin.
//! What a check finds is kept for the server in an `ActiveHealth`, apart from what its requests find (the failures that
//! leave it out, see `server`): a request that succeeds does not make an unhealthy server healthy, and a check that
//! passes does not clear the failures of its requests. A server that is unhealthy cannot be chosen, whether or not it
//! is the only server of its group, and it is checked all the same, as a server that is drained is.
//!
//! A check that fails is one that the server fails: it is not reached, it cannot be spoken to over TLS, the request
//! cannot be sent, the head of the answer does not come, is cut off or is not one (`connect`, `send`, `head`,
//! `invalid`; a status outside 100 to 599 is a head that is not one), it does not answer in time (`timeout`), or its
//! status is not one of a pass (`status`). A check that the proxy itself cannot make (no descriptor or port is left)
//! counts for nothing, passed or failed, and leaves what the last check found as it was: it is no word about the
//! server, and counting it would find every server of the proxy unhealthy at once. A check does not count as a request:
//! it has no part in the requests that a server has, in the failures that leave it out, or in `Group::failures`.
//!
//! The checks are made at once, as many as `ALL_AT_ONCE` in all and `GROUP_AT_ONCE` in one group, and a check may take
//! `timeout` from the time it is let begin. The first check of a server is made after a time between 0 and `interval`
//! that the identity of the server decides (`delay`), so that the servers of a group are not all asked in the same
//! moment; a server that was checked before the configuration was read again, and goes on with that check
//! (`Group::follow`), is asked `interval` after its last check. A check is due `interval` after the start of the one
//! before it, the start being the moment it was let begin: a check that waited for its place begins late, and so do
//! the later ones of the server, so that the time between two checks is longer than `interval` when the places are
//! all taken, or the proxy is busy.
//!
//! The tasks belong to the setup they were started for (`Probes`): they end when it is dropped. The main loop starts
//! them when the listeners are bound and when a reading of the configuration replaces the setup, and ends them when it
//! stops, so no server is checked before the proxy listens.
//!
//! The figures are atomic numbers, written by the one task of the server and read one at a time.

use std::ops::RangeInclusive;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

use super::snapshot::HealthState;
use super::{Group, Server, Upstreams, canonical};
use crate::config::Health;
use crate::forward::origin::{Ask, OriginError, probe};
use crate::forward::select::{Place, place};
use crate::inbound::conn::Setup;
use crate::inspect::driver::BodyHold;

/// The most checks that are made at once in all the groups, and in one group.
const ALL_AT_ONCE: usize = 32;
const GROUP_AT_ONCE: usize = 8;

/// How the last check of a server went: the words of `reason` of the state of a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Reason {
    /// The server answered with a status of a pass.
    Ok = 1,
    /// The server answered with a status that is not one of a pass.
    Status,
    Connect,
    Send,
    Head,
    Invalid,
    Timeout,
}

impl Reason {
    const ALL: [Reason; 7] = [
        Reason::Ok,
        Reason::Status,
        Reason::Connect,
        Reason::Send,
        Reason::Head,
        Reason::Invalid,
        Reason::Timeout,
    ];

    pub(super) fn word(self) -> &'static str {
        match self {
            Reason::Ok => "ok",
            Reason::Status => "status",
            Reason::Connect => "connect",
            Reason::Send => "send",
            Reason::Head => "head",
            Reason::Invalid => "invalid",
            Reason::Timeout => "timeout",
        }
    }

    fn code(self) -> u8 {
        self as u8
    }

    /// The reason that has this code; none for 0, which is a server that was not checked yet.
    fn of(code: u8) -> Option<Reason> {
        Reason::ALL.into_iter().find(|reason| reason.code() == code)
    }
}

/// A check that counts: how it went, and the status of the answer if there was one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Checked {
    pub(super) reason: Reason,
    pub(super) status: Option<u16>,
}

impl Checked {
    fn passed(self) -> bool {
        self.reason == Reason::Ok
    }
}

/// What came of a check that was made, if it counts: `statuses` are those of a pass. A check that the proxy could not
/// make (`Local`) does not count, and no other error of the exchange with a server can come of a check: the other
/// two (`Unavailable` and `Body`) are named so that none is left out unseen.
pub(super) fn judge(
    made: Result<u16, OriginError>,
    statuses: &RangeInclusive<u16>,
) -> Option<Checked> {
    match made {
        // hyper reads a status up to 999, and the state of a group shows a status of 100 to 599 and no other (see
        // `admin::waf::control`): a status outside them is a head that is not one, as `check_head` finds for a request.
        Ok(status) if !(100..=599).contains(&status) => Some(Checked {
            reason: Reason::Invalid,
            status: None,
        }),
        Ok(status) => Some(Checked {
            reason: if statuses.contains(&status) {
                Reason::Ok
            } else {
                Reason::Status
            },
            status: Some(status),
        }),
        Err(error) => {
            let reason = match error {
                OriginError::Connect => Reason::Connect,
                OriginError::Send => Reason::Send,
                OriginError::Head => Reason::Head,
                OriginError::Invalid => Reason::Invalid,
                // The time of a check is its own: no other end bounds it, so a stage that ran out is the check that
                // did.
                OriginError::Late => Reason::Timeout,
                OriginError::Local | OriginError::Unavailable | OriginError::Body => return None,
            };
            Some(Checked {
                reason,
                status: None,
            })
        }
    }
}

/// What the checks have found out about a server: whether it is unhealthy, how many checks in a row have gone against
/// the verdict it has, and how the last check went. It is shared by the server of the group that is replaced and that
/// of the group that replaces it when their groups have the same `health` and the server is spoken to as it was (see
/// `Group::follow`). One task writes it.
#[derive(Default)]
pub(super) struct ActiveHealth {
    down: AtomicBool,
    /// The checks in a row that went against the verdict: failures while the server is healthy, passes while it is
    /// not. It is 0 when the last check went with the verdict, and when the verdict has just changed.
    streak: AtomicU32,
    /// The status of the last check; 0: it had none.
    status: AtomicU16,
    /// The `Reason` of the last check; 0: the server was not checked yet.
    reason: AtomicU8,
    /// When the last check that counted ended, in milliseconds from the start that the times of the servers are counted
    /// from (see `Group::since`).
    checked: AtomicU64,
}

impl ActiveHealth {
    /// Whether the checks have found the server unhealthy.
    pub(super) fn down(&self) -> bool {
        self.down.load(Ordering::Relaxed)
    }

    /// When the last check ended, if the server was checked.
    pub(super) fn checked(&self) -> Option<u64> {
        Reason::of(self.reason.load(Ordering::Relaxed))
            .map(|_| self.checked.load(Ordering::Relaxed))
    }

    /// Takes a check that ended `at` milliseconds from the start. The verdict changes when `health.fails` failures in a
    /// row come while the server is healthy, or `health.passes` passes in a row while it is not.
    pub(super) fn record(&self, checked: Checked, health: &Health, at: u64) {
        let down = self.down();
        // A failure of a healthy server and a pass of one that is not go against its verdict.
        let against = checked.passed() == down;
        let streak = if against {
            self.streak.load(Ordering::Relaxed).saturating_add(1)
        } else {
            0
        };
        let needed = if down { health.passes } else { health.fails };
        if streak >= needed {
            self.down.store(!down, Ordering::Relaxed);
            self.streak.store(0, Ordering::Relaxed);
        } else {
            self.streak.store(streak, Ordering::Relaxed);
        }
        self.status
            .store(checked.status.unwrap_or(0), Ordering::Relaxed);
        self.checked.store(at, Ordering::Relaxed);
        self.reason.store(checked.reason.code(), Ordering::Relaxed);
    }

    /// The server as the state of the group shows it at `now`, in milliseconds from the start.
    pub(super) fn state(&self, now: u64) -> HealthState {
        let reason = Reason::of(self.reason.load(Ordering::Relaxed));
        HealthState {
            down: self.down(),
            streak: self.streak.load(Ordering::Relaxed),
            status: Some(self.status.load(Ordering::Relaxed)).filter(|status| *status != 0),
            reason: reason.map(Reason::word),
            checked_ms: reason.map(|_| now.saturating_sub(self.checked.load(Ordering::Relaxed))),
        }
    }
}

/// The tasks that check the servers of the groups of one setup. They end when this is dropped: it is held by the main
/// loop, which drops it when a reading of the configuration replaces the setup, and when it stops.
pub struct Probes {
    _tasks: JoinSet<()>,
}

impl Probes {
    /// Starts a task for each server of each group of `setup` that has `health`. The runtime has to be entered.
    pub fn start(setup: &Arc<Setup>) -> Probes {
        let mut tasks = JoinSet::new();
        let Some(hold) = no_body() else {
            return Probes { _tasks: tasks };
        };
        let everything = Arc::new(Semaphore::new(ALL_AT_ONCE));
        for (at, group) in setup.upstreams.groups.iter().enumerate() {
            if group.health.is_none() {
                continue;
            }
            let own = Arc::new(Semaphore::new(GROUP_AT_ONCE));
            for index in 0..group.servers.len() {
                tasks.spawn(watch(
                    Arc::clone(setup),
                    (at, index),
                    Arc::clone(&hold),
                    [Arc::clone(&own), Arc::clone(&everything)],
                ));
            }
        }
        Probes { _tasks: tasks }
    }
}

/// The body that a check sends: none, and none of the byte budget of the requests, for it holds no permit of any
/// semaphore. A semaphore that has no permit gives a permit of 0 of them. `None` if it does not, which cannot be.
fn no_body() -> Option<Arc<BodyHold>> {
    let permit = Arc::new(Semaphore::new(0)).try_acquire_many_owned(0).ok()?;
    Some(Arc::new(BodyHold::new(Bytes::new(), permit)))
}

/// The group, the server and the `health` that the task of the server at `(group, server)` is for, if the setup has
/// them.
fn target(
    upstreams: &Upstreams,
    (group, server): (usize, usize),
) -> Option<(&Group, &Server, &Health)> {
    let group = upstreams.groups.get(group)?;
    Some((group, group.servers.get(server)?, group.health.as_ref()?))
}

/// The `Host` of the checks of a server: the one the group writes, else, for a group that speaks TLS, the name that
/// the server is checked for, else the address of the server with its port.
fn host(server: &Server, health: &Health) -> String {
    match (&health.host, server.secure()) {
        (Some(host), _) => host.clone(),
        (None, Some(secure)) => secure.host(),
        (None, None) => canonical(server.address()).to_string(),
    }
}

/// What the checks of a server ask for.
fn ask(server: &Server, health: &Health) -> Option<Ask> {
    Ask::new(&health.path, &host(server, health))
}

/// The time after the start of the tasks at which the server at `index` of `group` is first checked: from 0 up to
/// `interval`, decided by the bytes of the name of the group and of the place of the server in it (as the place tells
/// a server of a `hash` group from the others) and nothing else, so that it is the same each time the tasks start and
/// the servers of a group, and of the groups, do not all begin in one moment.
pub(super) fn delay(group: &str, place: &Place, interval: Duration) -> Duration {
    let mut hasher = Sha256::new();
    hasher.update(group.as_bytes());
    hasher.update([0]);
    hasher.update(place);
    let [a, b, c, d, e, f, g, h, ..]: [u8; 32] = hasher.finalize().into();
    let span = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
    Duration::from_millis(u64::from_be_bytes([a, b, c, d, e, f, g, h]) % span.max(1))
}

impl Group {
    /// The place of the server at `index` among the servers of the group, as `Hash` takes it.
    fn place_of(&self, index: usize) -> Option<Place> {
        let address = canonical(self.servers.get(index)?.address());
        let nth = self
            .servers
            .iter()
            .take(index)
            .filter(|server| canonical(server.address()) == address)
            .count();
        Some(place(address, nth))
    }

    /// The instant `ms` milliseconds after the start that the times of the servers are counted from.
    fn at(&self, ms: u64) -> Instant {
        self.born
            .checked_add(Duration::from_millis(ms))
            .unwrap_or(self.born)
    }

    /// When the server at `index` is first checked by a task that starts now: `interval` after its last check, if it
    /// has one that it goes on with, else after `delay`.
    fn first_check(&self, index: usize, server: &Server, health: &Health) -> Instant {
        let interval = u64::try_from(health.interval.as_millis()).unwrap_or(u64::MAX);
        match server.active().checked() {
            Some(last) => self.at(last.saturating_add(interval)),
            None => {
                let wait = self.place_of(index).map_or(Duration::ZERO, |place| {
                    delay(&self.name, &place, health.interval)
                });
                Instant::now()
                    .checked_add(wait)
                    .unwrap_or_else(Instant::now)
            }
        }
    }
}

/// The task of one server: waits for its first check, and then makes a check of it when `health.interval` has gone
/// by since the start of the one before, the start being the moment that one was let begin. A check begins when the
/// group has a place for it and then all the groups do (taken in that order: a group with many checks due at once holds
/// only places of its own meanwhile, and the other groups are not kept from the places they have), and its time is
/// counted from then. A check that does not count (see `judge`) leaves the server as it was. The task does not look
/// anything up by an index that can fail without ending: a setup that has not the server ends it, which cannot be.
async fn watch(
    setup: Arc<Setup>,
    at: (usize, usize),
    hold: Arc<BodyHold>,
    [own, everything]: [Arc<Semaphore>; 2],
) {
    let Some((group, server, health)) = target(&setup.upstreams, at) else {
        return;
    };
    let Some(ask) = ask(server, health) else {
        return;
    };
    let mut due = group.first_check(at.1, server, health);
    loop {
        sleep_until(due).await;
        let (Ok(_in_group), Ok(_in_all)) = (own.acquire().await, everything.acquire().await) else {
            return;
        };
        let began = Instant::now();
        let made = probe(server, &setup.cfg, &ask, &hold, health.timeout).await;
        if let Some(checked) = judge(made, &health.status) {
            server
                .active()
                .record(checked, health, group.since(Instant::now()));
        }
        due = began.checked_add(health.interval).unwrap_or(began);
    }
}

#[cfg(test)]
mod tests;
