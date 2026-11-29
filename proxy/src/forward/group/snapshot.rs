//! The state of the groups and of their servers at one moment: what the control socket and `/metrics` show, and the
//! only way they read it.
//!
//! A group is read once (`Group::state`), at a time `now`, into plain values: the choice of the group, and for each
//! server in the order of the group (the order of its addresses once the names are looked up) the figures of its
//! settings, whether an operator drained it or set its weight, whether it can be used, how long it is left out, how
//! many failures it counts, what the checks of its group have found of it, and how many requests it has. What a server counts is decided here, in one place, from what
//! `Server` keeps (see `Server::counted`):
//!
//! - `weight` is the weight of the configuration, and `weight_override` the one an operator set, if one did; the
//!   choice goes by the second where there is one.
//! - `drain` is whether an operator drained the server.
//! - `usable` is the decision of `Group::usable`: a server that is drained, or that the checks of its group have found
//!   unhealthy, cannot be used, and one that is neither can be when it is the only server of its group, or when it is
//!   not left out. A `backup` server that can be used is still not chosen while a server that is not `backup` can be.
//! - `excluded_ms` is how long the server is left out for its failures, 0 when it is not. The only server of a group
//!   is never left out, and neither is a server with a `max_fails` of 0, so both are 0; a server that is drained is
//!   not left out for that, and shows what its failures have made of it all the same.
//! - `fails` is the number of failures that the server counts in its last window, while that window is open (it was
//!   not begun `fail_timeout` ago or more) and while the server is left out, so that a server that is left out shows
//!   the failures that left it out after the window has gone by; it is 0 else, for the next failure begins a new
//!   window. It is 0 for a `max_fails` of 0, and the only server of a group counts its failures all the same.
//! - `health` is what the checks have found of the server, and is there only if its group has `health` (see
//!   `HealthState`).
//!
//! The numbers are atomic and are read one at a time, so the figures of one server are not all of one instant: a
//! failure that comes while a server is read may be in some of them and not in others. Nothing a client sees depends
//! on that.

use std::net::SocketAddr;

use tokio::time::Instant;

use super::{Group, Upstreams, canonical};

/// A server at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerState {
    /// The place of the server in its group.
    pub index: usize,
    pub address: SocketAddr,
    /// The weight of the configuration.
    pub weight: i64,
    /// The weight that an operator set, if one did.
    pub weight_override: Option<i64>,
    pub backup: bool,
    pub max_fails: u32,
    pub fail_timeout_ms: u64,
    /// Whether an operator drained the server.
    pub drain: bool,
    /// Whether the server can be chosen now.
    pub usable: bool,
    /// The milliseconds the server is left out for its failures; 0: it is not.
    pub excluded_ms: u64,
    /// The failures that the server counts, as said above.
    pub fails: u32,
    /// The requests that the server has.
    pub in_progress: u64,
    /// What the checks have found of the server; none if its group has no `health`.
    pub health: Option<HealthState>,
}

/// What the checks have found of a server at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthState {
    /// The checks have found the server unhealthy.
    pub down: bool,
    /// The checks in a row that went against what the server is found to be (failures of a healthy server, passes
    /// of an unhealthy one); 0 when the last check went with it, and when it was found otherwise just now.
    pub streak: u32,
    /// The status of the last check; none if it had no status, or there was no check.
    pub status: Option<u16>,
    /// How the last check went (`ok`, `status`, `connect`, `send`, `head`, `invalid` or `timeout`); none if the server
    /// was not checked yet.
    pub reason: Option<&'static str>,
    /// The milliseconds since the last check ended; none if the server was not checked yet.
    pub checked_ms: Option<u64>,
}

/// A group at one moment: its name, the word of its `balance`, and its servers in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupState<'a> {
    pub name: &'a str,
    pub balance: &'static str,
    pub servers: Vec<ServerState>,
}

impl GroupState<'_> {
    /// How many servers can be chosen now.
    pub fn usable(&self) -> usize {
        self.servers.iter().filter(|server| server.usable).count()
    }

    /// The requests that all the servers have.
    pub fn in_progress(&self) -> u64 {
        self.servers
            .iter()
            .fold(0, |sum, server| sum.saturating_add(server.in_progress))
    }
}

impl Group {
    /// The group at `now`.
    fn state(&self, now: Instant) -> GroupState<'_> {
        let at = self.since(now);
        let alone = self.servers.len() == 1;
        GroupState {
            name: &self.name,
            balance: self.method.name(),
            servers: self
                .servers
                .iter()
                .enumerate()
                .map(|(index, server)| {
                    let counted = server.counted(at, alone);
                    ServerState {
                        index,
                        address: canonical(server.address()),
                        weight: server.configured_weight(),
                        weight_override: server
                            .weight_override()
                            .map(|weight| i64::from(weight.get())),
                        backup: self.turn.is_backup(index),
                        max_fails: server.max_fails(),
                        fail_timeout_ms: server.fail_timeout_ms(),
                        drain: server.drained(),
                        usable: self.usable(index, at),
                        excluded_ms: counted.excluded_ms,
                        fails: counted.fails,
                        in_progress: server.in_use(),
                        health: self.health.as_ref().map(|_| server.active().state(at)),
                    }
                })
                .collect(),
        }
    }
}

impl Upstreams {
    /// The number of groups of the configuration.
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    /// Every group of the configuration in its order, as it is at `now`. The way to the admin process is not one of
    /// them.
    pub fn states(&self, now: Instant) -> impl Iterator<Item = GroupState<'_>> {
        self.groups.iter().map(move |group| group.state(now))
    }

    /// The group called `name`, as it is at `now`.
    pub fn state_of(&self, name: &str, now: Instant) -> Option<GroupState<'_>> {
        self.named(name).map(|group| group.state(now))
    }
}
