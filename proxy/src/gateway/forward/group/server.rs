//! A server of a group, what it counts of its failures to be left out, what the checks of its group have found of it,
//! how many requests it has, and what an operator has done to it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::health::ActiveHealth;
use super::lasting::{InUse, Lasting};
use super::operate::Weight;
use crate::config::ServerConfig;
use crate::forward::pool::Pool;
use crate::forward::tls::Secure;

/// A server of a group: where it is, its weight, how it counts, its view of the pool of the group, how it is spoken
/// to if the group has `tls`, what has failed, what the checks have found of it, how many requests it has, and whether
/// an operator drained it or set its weight. What has failed is shared with the same server of the group that this one
/// replaces, and of the group that replaces this one, if it counts and is spoken to as they are; what the checks have
/// found is shared with it if its group has the same `health` and it is spoken to as it was; how many requests it
/// has, whether it is drained and the weight an operator set are shared with it whatever the two are like (see
/// `follow`).
pub struct Server {
    address: SocketAddr,
    weight: i64,
    max_fails: u32,
    fail_timeout_ms: u64,
    pool: Pool,
    secure: Option<Secure>,
    passive: Arc<PassiveHealth>,
    active: Arc<ActiveHealth>,
    lasting: Arc<Lasting>,
}

/// What a server counts of its failures to be left out: the failures in the window, and the time until which the
/// server is left out. The times are milliseconds from the start that the groups of all the readings of the
/// configuration count from (see `Group::since`).
#[derive(Default)]
struct PassiveHealth {
    /// Failures in the window that began at `window`.
    fails: AtomicU32,
    window: AtomicU64,
    /// The server is left out until this time.
    down_until: AtomicU64,
}

/// What a server counts of its failures at one moment, as the state of the group shows it (see `snapshot`).
pub(super) struct Counted {
    /// The milliseconds the server is left out for; 0: it is not.
    pub(super) excluded_ms: u64,
    /// The failures that it counts, while its window is open or it is left out; else 0.
    pub(super) fails: u32,
}

impl Server {
    pub(super) fn new(cfg: &ServerConfig, pool: Pool, secure: Option<Secure>) -> Server {
        Server {
            address: cfg.address,
            weight: i64::from(cfg.weight),
            max_fails: cfg.max_fails,
            // The configuration bounds it to an hour, so this is exact.
            fail_timeout_ms: u64::try_from(cfg.fail_timeout.as_millis()).unwrap_or(u64::MAX),
            pool,
            secure,
            passive: Arc::default(),
            active: Arc::default(),
            lasting: Arc::default(),
        }
    }

    /// Goes on with what `earlier` keeps. The requests that it has are counted together whatever the two servers are
    /// like, for a request is the same request whatever their `max_fails`, `fail_timeout` and TLS are; so are the drain
    /// and the weight of an operator, which are about the server and not about how it counts. The failures
    /// that it counts are counted together only if this server counts and is spoken to as it is: the same `max_fails`
    /// and `fail_timeout`, and either neither has TLS or both check for the same name against authorities that are
    /// the same bytes. The failures in the window and the time until which a server is left out are counted with
    /// these, so with another `max_fails` or `fail_timeout` they would not mean what they meant, and a failure of TLS
    /// may not be one with other authorities. What the checks have found is gone on with if the two groups have the
    /// same `health` (`health_alike`, which the group tells) and this server is spoken to as the other one was: the
    /// checks go through TLS, so with other authorities or another name what they found would not mean the same.
    pub(super) fn follow(&mut self, earlier: &Server, health_alike: bool) {
        self.lasting = Arc::clone(&earlier.lasting);
        let spoken_alike = match (&self.secure, &earlier.secure) {
            (None, None) => true,
            (Some(secure), Some(earlier)) => secure.same_as(earlier),
            (Some(_), None) | (None, Some(_)) => false,
        };
        if spoken_alike
            && self.max_fails == earlier.max_fails
            && self.fail_timeout_ms == earlier.fail_timeout_ms
        {
            self.passive = Arc::clone(&earlier.passive);
        }
        if spoken_alike && health_alike {
            self.active = Arc::clone(&earlier.active);
        }
    }

    /// Whether this server counts the failures of `earlier`: the two have what has failed in common.
    pub(super) fn continues(&self, earlier: &Server) -> bool {
        Arc::ptr_eq(&self.passive, &earlier.passive)
    }

    /// Whether this server goes on with what the checks found of `earlier`: the two have it in common.
    pub(super) fn continues_checks(&self, earlier: &Server) -> bool {
        Arc::ptr_eq(&self.active, &earlier.active)
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The weight of the server as the configuration gives it.
    pub(super) fn configured_weight(&self) -> i64 {
        self.weight
    }

    /// The weight that an operator set for the server, if one did.
    pub(super) fn weight_override(&self) -> Option<Weight> {
        self.lasting.weight()
    }

    /// The weight of the server in the choice among the servers of its group: the one an operator set, or else the one
    /// the configuration gives.
    pub(super) fn weight(&self) -> i64 {
        self.lasting
            .weight()
            .map_or(self.weight, |weight| i64::from(weight.get()))
    }

    /// Whether an operator drained the server: it is chosen for no new request.
    pub(super) fn drained(&self) -> bool {
        self.lasting.drained()
    }

    /// What the checks of the group have found of the server.
    pub(super) fn active(&self) -> &ActiveHealth {
        &self.active
    }

    /// Whether the checks have found the server unhealthy: it is chosen for no new request.
    pub(super) fn unhealthy(&self) -> bool {
        self.active.down()
    }

    pub(super) fn set_drained(&self, drained: bool) {
        self.lasting.set_drained(drained);
    }

    /// Sets the weight of an operator, or takes it away (`None`). Whether the weight is another than it was.
    pub(super) fn set_weight_override(&self, weight: Option<Weight>) -> bool {
        self.lasting.set_weight(weight)
    }

    /// Whether an operator did something to the server that is kept: it is drained, or has a weight that was set.
    pub(super) fn operated(&self) -> bool {
        self.drained() || self.weight_override().is_some()
    }

    /// The failures within `fail_timeout` that leave the server out, as the configuration gives it; 0: it counts none.
    pub(super) fn max_fails(&self) -> u32 {
        self.max_fails
    }

    /// The time in milliseconds of a window of failures and of the time a server is left out, as the configuration
    /// gives it.
    pub(super) fn fail_timeout_ms(&self) -> u64 {
        self.fail_timeout_ms
    }

    pub(in crate::gateway::forward) fn pool(&self) -> &Pool {
        &self.pool
    }

    /// The number of requests that the server has: those that were chosen for it and whose answers are not over.
    pub(in crate::gateway::forward) fn in_use(&self) -> u64 {
        self.lasting.in_use()
    }

    /// Counts a request against the server, until the value that is returned is dropped.
    pub(in crate::gateway::forward) fn count_request(&self) -> InUse {
        InUse::new(&self.lasting)
    }

    /// How to speak TLS to the server, if the group has `tls`; `None`: the connection is plain.
    pub(in crate::gateway::forward) fn secure(&self) -> Option<&Secure> {
        self.secure.as_ref()
    }

    /// Counts a failure that came `now` milliseconds after the start that the times are counted from (see
    /// `Group::since`).
    pub(super) fn fail(&self, now: u64) {
        if self.max_fails == 0 {
            return;
        }
        let expired =
            now.saturating_sub(self.passive.window.load(Ordering::Relaxed)) >= self.fail_timeout_ms;
        let fails = if self.passive.fails.load(Ordering::Relaxed) == 0 || expired {
            self.passive.window.store(now, Ordering::Relaxed);
            1
        } else {
            self.passive.fails.load(Ordering::Relaxed).saturating_add(1)
        };
        self.passive.fails.store(fails, Ordering::Relaxed);
        if fails >= self.max_fails {
            self.passive
                .down_until
                .store(now.saturating_add(self.fail_timeout_ms), Ordering::Relaxed);
        }
    }

    /// Forgets the failures that count against the server and the time until which it is left out, so that it is
    /// chosen again and needs `max_fails` new failures to be left out. The server of the group that this one replaces,
    /// and of the group that replaces this one, if they count as it does, forget them too: they are the same numbers.
    /// What the checks found of the server is not touched: if it is unhealthy it is not chosen again by this.
    pub(super) fn clear_failures(&self) {
        self.passive.down_until.store(0, Ordering::Relaxed);
        self.passive.fails.store(0, Ordering::Relaxed);
        self.passive.window.store(0, Ordering::Relaxed);
    }

    pub(super) fn up(&self, now: u64) -> bool {
        self.max_fails == 0 || now >= self.passive.down_until.load(Ordering::Relaxed)
    }

    /// What the server counts of its failures at `now`, in milliseconds from the start that the times are counted
    /// from. `alone`: it is the only server of its group, which is never left out. A server is left out where `up`
    /// says it is not; it shows the failures that it counts while the window that they began is open (`fail` begins
    /// a new one when the window is over) and while it is left out.
    pub(super) fn counted(&self, now: u64, alone: bool) -> Counted {
        if self.max_fails == 0 {
            return Counted {
                excluded_ms: 0,
                fails: 0,
            };
        }
        let fails = self.passive.fails.load(Ordering::Relaxed);
        let window = self.passive.window.load(Ordering::Relaxed);
        let down_until = self.passive.down_until.load(Ordering::Relaxed);
        let excluded_ms = if alone {
            0
        } else {
            down_until.saturating_sub(now)
        };
        let open = now.saturating_sub(window) < self.fail_timeout_ms;
        Counted {
            excluded_ms,
            fails: if open || excluded_ms > 0 { fails } else { 0 },
        }
    }
}
