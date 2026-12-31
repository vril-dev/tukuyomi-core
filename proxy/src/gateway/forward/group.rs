//! The upstream groups, the routes that choose one, and which servers of a group can be used.
//!
//! A request goes to the route that is the most exact of those holding for it, or to the default route, which
//! names the default group and turns nobody away, edits nothing and has no `stream`; with neither it has no route
//! (`Upstreams::find`). A route names a group, tells which clients may use it (`Access`), how the request and the
//! response are edited (`Rewrite`), whether its responses may take long (`Stream`) and, if it is to take less than the
//! proxy does, how long a request body may be. A request may be another way
//! to write a request for a route that it does not hold for, so the access lists of every route that it could be
//! taken for are asked for, not only those of the route it goes to (`Upstreams::accesses`), and only if some route
//! has a list (`Upstreams::guarded`). A group has one or more servers and one pool of waiting connections
//! that they share, so the connections that wait are bounded for the group, not for each server. A group with `tls`
//! is reached over TLS at every server, and a group without it never is (see `tls`); as a waiting connection is
//! taken only for the server it is connected to, a plain connection is never used where TLS is wanted, nor the other
//! way round. The server a request goes to is chosen among the servers that can be used and that the request has not
//! tried yet: for the first try, the server that the cookie of the request names if the group has `sticky` and that
//! server is one that can be chosen, and otherwise as the `balance` of the group says (by weight, by the fewest
//! requests in use for the weight, or by the key of the request); by weight for the next ones (see `select`). The
//! answer of a group with `sticky` carries the cookie that names the server that answered (`Group::stick`).
//!
//! A server counts the failures of its requests (`Group::fail`; what a failure is, is said at `origin`). When
//! `max_fails` of them come within `fail_timeout`, counted from the first, the server is left out for
//! `fail_timeout`; after that it is used again, and needs `max_fails` new failures to be left out again. A server
//! with a `max_fails` of 0 is never left out, nor is the only server of a group. A group of which no server can be
//! used has none to give (`Group::pick` is `None`).
//!
//! A server also counts the requests that it has (`Server::count_request`): from when it is chosen for a request until
//! the answer to that request is over (see `origin`).
//!
//! A group with `health` has its servers checked while the proxy runs (see `health`): a server that the checks have
//! found unhealthy is chosen for no new request, however many servers its group has (the only server of a group, too,
//! which is then never chosen), whether or not it is a `backup` server, and the requests that it has go on. It is
//! found healthy again by the checks alone: a request that succeeds does not do it, and clearing the failures of an
//! operator does not touch it. What the checks found is kept apart from what the requests found.
//!
//! An operator acts on a running group through `Upstreams::operate` (see `operate`): a server that is drained is
//! chosen for no new request, however many servers its group has (the only server of a group, too, which is then
//! never chosen) and whether or not it is a `backup` server, and the requests that it has go on; the weight that an
//! operator sets takes the place of the weight of the configuration in every choice, and the group begins its weighted
//! round robin again; and the failures that count against a server can be cleared, so that a server that is left out
//! for them is chosen again at once (one that the checks found unhealthy is not: only its checks bring it back). The
//! state of the groups tells whether a server is drained and which weight is set.
//!
//! A group also counts all the failures of its servers from the start of the proxy (`Group::failures`), also those of
//! a server with a `max_fails` of 0, for `/metrics`.
//!
//! A server is named in a cookie by an identity that the name of its group and its place among the servers of the group
//! at its address make, under a key that is made when the proxy starts, so the cookie of a client is the same under the
//! new configuration as under the old one (`Upstreams::following` takes the same key), and fits as long as the name of
//! the group, the address of the server and the cookie of the group are the same.
//!
//! When the configuration is read again, a server goes on counting its failures (`Upstreams::following`). A group of
//! the new configuration is the group of the old one that has its name, and a server is the server of that group at
//! the same address (an IPv4 address written as IPv6 is the IPv4 address) that has the same place among the servers of
//! the group at that address: so the order in which a name is looked up does not matter, and a server that is written
//! twice is told from itself. A server that is the same in both goes on counting if it counts and is spoken to as it
//! was (`Server::follow`). The group of the old configuration, which serves the requests that began before the new one
//! was put in place, and the group of the new one then share what the server counts, so a failure counted by either
//! counts for both and the server is left out for as long as it was. Any other server counts from nothing, and
//! `Upstreams::anew` tells how many of the servers that were there before do. The requests that a server has are
//! shared whatever else is the same or not, so a request that began under the old configuration is counted down in
//! the new one when it ends, and so are the drain and the weight of an operator: a server that is drained or has a
//! weight set goes on so, whatever else changed in its settings, and `Upstreams::dropped` tells the groups that had a
//! server like that which the new configuration does not have. What the checks found of a server is gone on with
//! (`Server::follow`) only if the group has the same `health` as the group it replaces and the server is spoken to as
//! it was, and a group that does not go on with the servers that were found unhealthy is told by
//! `Upstreams::health_anew`; any other server is healthy and not checked yet, and its checks begin again (see `health`).
//! The failures of the group (`Group::failures`), the turn of the choice, the waiting connections and the way to the
//! admin process begin again with each reading.
//!
//! A configuration with `managed` and `admin` has the way to the admin process besides (`Upstreams::admin`): a route
//! that the proxy makes itself, which a request takes by its `Host` alone, whatever the routes say, to a group of its
//! own with the one server `admin.listen`. The group is not one of the groups of the configuration, so no route can
//! name it, and its name cannot be the name of one: it is not counted in `failures`.
//!
//! The state of the groups and of their servers that the control socket and `/metrics` show is read through
//! `Upstreams::states` and `Upstreams::state_of`, and only through them (see `snapshot`).
//!
//! The counts are atomic numbers that are read and written one at a time, so two failures that come in the same
//! instant may count as one; a count that is a little low or high changes how soon a server is left out, nothing
//! that a client sees. The times are milliseconds from one start, that of the first groups of the proxy, which the
//! groups of every later reading keep (`Upstreams::following`).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use http::HeaderMap;
use tokio::time::Instant;
use tukuyomi_kernel::Engine;

use crate::config::{
    AdminWay, Balance, CaptureMode, ForwardConfig, GroupConfig, Health, ProxyConfig, ResponseMode,
    RouteConfig, RouteKeep, ServerConfig, Stream,
};
use crate::forward::client_ip::Access;
use crate::forward::pool::Pool;
use crate::forward::rewrite::Rewrite;
use crate::forward::select::{Key, Method, Pinned, Sticky, Turn, unix_secs};
use crate::route::{RequestHost, Table};

mod health;
mod lasting;
mod operate;
mod server;
mod snapshot;

pub use self::health::Probes;
pub(in crate::gateway::forward) use self::lasting::InUse;
pub use self::operate::{Change, Missing, Weight};
pub use self::server::Server;
pub use self::snapshot::{GroupState, HealthState, ServerState};
pub use crate::forward::select::Secret;

/// The name of the group of the way to the admin process: not the name of a group of the configuration, which is made
/// of letters, digits, `-` and `_`.
const ADMIN_GROUP: &str = "admin route";

/// The groups of the configuration, and the routes to them.
pub struct Upstreams {
    groups: Vec<Group>,
    routes: Table<RouteConfig>,
    /// The route for a request that no other route holds for.
    default: Option<RouteConfig>,
    /// Some route has an access list.
    guarded: bool,
    admin: Option<Admin>,
    /// The start that the times of the servers are counted from: that of the first groups of the proxy.
    born: Instant,
}

/// The way to the admin process: the name of its host, in lowercase, who may use it, and its group.
struct Admin {
    host: String,
    access: Access,
    group: Group,
    /// No edit: the request goes to the admin process as it came.
    rewrite: Rewrite,
}

/// The route a request takes: the group it goes to, how it edits the request and the response, the times of a
/// response that may take long, the limit on the body of a request that is lower than the proxy's, how the
/// records of its requests are kept, and whether the requests that a rule judged are copied.
#[derive(Clone, Copy)]
pub struct Route<'a> {
    pub group: &'a Group,
    pub rewrite: &'a Rewrite,
    pub stream: Option<&'a Stream>,
    pub max_body: Option<usize>,
    /// How the records of its requests are kept, if the route says; the default route does not.
    pub records: Option<RouteKeep>,
    /// Whether the requests that a rule blocked or detected are copied, if the route says; the default route does not.
    /// The way to the admin process says `Off`, whatever `capture.requests` is: its requests hold the sessions and the
    /// passwords of the people who use it.
    pub capture: Option<CaptureMode>,
    /// What the route does with the responses of its requests. The default route and the way to the admin process
    /// have `Off`: the answers of the admin process hold what its screens show, the attacks that the logs hold.
    pub inspect_response: ResponseMode,
}

impl Upstreams {
    /// The groups, with a pool for each group as `proxy` says, and the cookies of the groups with `sticky` signed with
    /// `secret`. `cfg` has been checked.
    pub fn new(cfg: &ForwardConfig, proxy: &ProxyConfig, secret: &Secret) -> Upstreams {
        Upstreams::with(cfg, proxy, secret, Instant::now())
    }

    /// The groups of `cfg`, whose servers go on counting the failures of the servers of `earlier`, the groups that
    /// they replace, as far as `Server::follow` allows (see the module documentation). The requests that a server has
    /// are shared whatever else is the same or not. The times are counted from the start of `earlier`. `secret` is the
    /// one that `earlier` was made with. `cfg` has been checked.
    pub fn following(
        cfg: &ForwardConfig,
        proxy: &ProxyConfig,
        secret: &Secret,
        earlier: &Upstreams,
    ) -> Upstreams {
        let mut upstreams = Upstreams::with(cfg, proxy, secret, earlier.born);
        for group in &mut upstreams.groups {
            if let Some(old) = earlier.named(group.name()) {
                group.follow(old);
            }
        }
        upstreams
    }

    fn with(cfg: &ForwardConfig, proxy: &ProxyConfig, secret: &Secret, born: Instant) -> Upstreams {
        Upstreams {
            groups: cfg
                .groups
                .iter()
                .map(|group| {
                    let sticky = group
                        .sticky
                        .as_ref()
                        .map(|sticky| Sticky::new(sticky, &group.name, &group.servers, secret));
                    Group::new(group, proxy, born, sticky)
                })
                .collect(),
            routes: cfg.routes.clone(),
            default: cfg.default.map(RouteConfig::plain),
            guarded: cfg.routes.targets().any(|route| !route.access.is_empty()),
            admin: cfg.admin.as_ref().map(|way| Admin::new(way, proxy, born)),
            born,
        }
    }

    /// The group called `name`.
    fn named(&self, name: &str) -> Option<&Group> {
        self.groups.iter().find(|group| **group.name() == *name)
    }

    /// The way to the admin process for a request with this `Host` value, if it has the name of the host of the way
    /// (in any case, with a port or a last `.`), and the access list that its client has to pass. No route of the
    /// configuration is asked for such a request.
    pub fn admin(&self, host: Option<&[u8]>) -> Option<(Route<'_>, &Access)> {
        let admin = self.admin.as_ref()?;
        let named = RequestHost::parse(host?)?
            .name()
            .eq_ignore_ascii_case(admin.host.as_bytes());
        named.then_some((
            Route {
                group: &admin.group,
                rewrite: &admin.rewrite,
                stream: None,
                max_body: None,
                records: None,
                capture: Some(CaptureMode::Off),
                inspect_response: ResponseMode::Off,
            },
            &admin.access,
        ))
    }

    /// Whether some route has an access list. If none has, no request is turned away by one, and `accesses` need
    /// not be asked.
    pub fn guarded(&self) -> bool {
        self.guarded
    }

    /// The route for a request with this `Host` value and this request target: the most exact one that holds for it,
    /// or else the default route.
    pub fn find(&self, host: Option<&[u8]>, target: &[u8]) -> Option<Route<'_>> {
        let found = self.routes.find(host, target).or(self.default.as_ref())?;
        Some(Route {
            group: self.groups.get(found.group)?,
            rewrite: &found.rewrite,
            stream: found.stream.as_ref(),
            max_body: found.max_body,
            records: found.records,
            capture: found.capture,
            inspect_response: found.inspect_response,
        })
    }

    /// The access lists that a request with this `Host` value and this request target has to pass: those of the routes
    /// it could be taken for, however it is written, the route it goes to among them (see `Table::could_hold`). The
    /// default route has none.
    pub fn accesses<'a>(
        &'a self,
        host: Option<&'a [u8]>,
        target: &'a [u8],
    ) -> impl Iterator<Item = &'a Access> {
        self.routes
            .could_hold(host, target)
            .map(|route| &route.access)
    }

    /// The name of every group with the failures counted for it since the start, in the order of the configuration.
    pub fn failures(&self) -> impl Iterator<Item = (&str, u64)> {
        self.groups
            .iter()
            .map(|group| (&**group.name(), group.failures()))
    }

    /// The groups that have servers that do not go on counting the failures of the servers of `earlier`, the groups
    /// that these replace, with how many such servers each has, in the order of the configuration. A server that has
    /// no counterpart in `earlier` (one that is added, and each one of a group that is added or has another name)
    /// counts from nothing in any case, and is not counted here.
    pub fn anew<'a>(&'a self, earlier: &'a Upstreams) -> impl Iterator<Item = (&'a str, usize)> {
        self.groups.iter().filter_map(move |group| {
            let anew = group.anew(earlier.named(group.name())?);
            (anew > 0).then_some((&**group.name(), anew))
        })
    }

    /// The groups that have servers that were found unhealthy in the groups of `earlier`, the groups that these replace,
    /// and do not go on so, with how many such servers each has, in the order of the configuration: a group with
    /// another `health`, or none, and a server that is spoken to in another way, begins again with servers that are
    /// healthy and not checked yet. A server that has no counterpart in `earlier` is not counted.
    pub fn health_anew<'a>(
        &'a self,
        earlier: &'a Upstreams,
    ) -> impl Iterator<Item = (&'a str, usize)> {
        self.groups.iter().filter_map(move |group| {
            let anew = group.health_anew(earlier.named(group.name())?);
            (anew > 0).then_some((&**group.name(), anew))
        })
    }

    /// The groups of `earlier`, the groups that these replace, that had servers that are drained or have a weight that
    /// was set, which the servers of this configuration are not the same as (see `counterpart`), with how many such
    /// servers each had, in the order of `earlier`. A group that this configuration does not have is one of them. What
    /// those servers had is not kept.
    pub fn dropped<'a>(&'a self, earlier: &'a Upstreams) -> impl Iterator<Item = (&'a str, usize)> {
        earlier.groups.iter().filter_map(move |old| {
            let dropped = old.dropped(self.named(old.name()));
            (dropped > 0).then_some((&**old.name(), dropped))
        })
    }

    /// The group at `index`, for the tests.
    #[cfg(test)]
    pub(crate) fn group(&self, index: usize) -> &Group {
        &self.groups[index]
    }
}

/// `address` with an IPv4 address that is written as IPv6 as the IPv4 address, so that the two are told to be the same
/// (as the check of the configuration tells the servers of two groups apart).
pub(in crate::gateway::forward) fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

/// The server of `earlier` that the one at `index` of `servers` is the same as: the one at the same address that has
/// the same place among the servers of its group at that address. `None` if there is none.
fn counterpart<'a>(servers: &[Server], index: usize, earlier: &'a [Server]) -> Option<&'a Server> {
    let address = canonical(servers.get(index)?.address());
    let there = |server: &&Server| canonical(server.address()) == address;
    let place = servers.iter().take(index).filter(there).count();
    earlier.iter().filter(there).nth(place)
}

/// The servers of a request that were tried already. A group has at most 64.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Tried(u64);

impl Tried {
    /// Whether no server was tried: the request is at its first try.
    fn is_empty(self) -> bool {
        self.0 == 0
    }

    fn has(self, index: usize) -> bool {
        // An index past the last bit counts as tried, so that it is never chosen.
        u32::try_from(index)
            .ok()
            .and_then(|bit| self.0.checked_shr(bit))
            .is_none_or(|rest| rest & 1 == 1)
    }

    pub(super) fn add(&mut self, index: usize) {
        if let Some(bit) = u32::try_from(index)
            .ok()
            .and_then(|bit| 1u64.checked_shl(bit))
        {
            self.0 |= bit;
        }
    }
}

/// A group: its name, the engine that inspects the requests that go to it, its servers and the state of the choice
/// among them.
pub struct Group {
    name: Arc<str>,
    engine: Engine,
    servers: Vec<Server>,
    turn: Turn,
    /// How the first server of a request is chosen.
    method: Method,
    /// The check that the servers are put to, if the group has one.
    health: Option<Health>,
    born: Instant,
    /// The failures of all the servers, counted since the start.
    failures: AtomicU64,
    /// The cookie that names the server of an answer, if the group has `sticky`.
    sticky: Option<Sticky>,
}

impl Admin {
    /// The group has the one server, which is never left out, as the only server of a group is not.
    fn new(way: &AdminWay, proxy: &ProxyConfig, born: Instant) -> Admin {
        let group = GroupConfig {
            name: ADMIN_GROUP.to_owned(),
            servers: vec![ServerConfig {
                address: way.server,
                weight: 1,
                max_fails: 0,
                fail_timeout: Duration::from_secs(1),
                backup: false,
            }],
            tls: None,
            engine: way.engine,
            balance: Balance::RoundRobin,
            health: None,
            sticky: None,
        };
        Admin {
            host: way.host.clone(),
            access: way.access.clone(),
            group: Group::new(&group, proxy, born, None),
            rewrite: Rewrite::default(),
        }
    }
}

impl Group {
    fn new(cfg: &GroupConfig, proxy: &ProxyConfig, born: Instant, sticky: Option<Sticky>) -> Group {
        let pool = Pool::new(proxy);
        Group {
            name: Arc::from(cfg.name.as_str()),
            engine: cfg.engine,
            servers: cfg
                .servers
                .iter()
                .enumerate()
                .map(|(index, server)| {
                    let secure = cfg.tls.as_ref().map(|tls| tls.secure(index));
                    Server::new(server, pool.of(index), secure)
                })
                .collect(),
            turn: Turn::new(&cfg.servers),
            method: Method::new(&cfg.balance, &cfg.servers),
            health: cfg.health.clone(),
            born,
            failures: AtomicU64::new(0),
            sticky,
        }
    }

    pub fn name(&self) -> &Arc<str> {
        &self.name
    }

    /// The engine that inspects the requests that go to the group.
    pub fn engine(&self) -> Engine {
        self.engine
    }

    /// Makes the servers of this group go on counting the failures of the servers of `earlier` that they are the
    /// same as, as far as `Server::follow` allows, and go on with what the checks found of them if the two groups have
    /// the same `health` (a group that has none has nothing to go on with). They share the requests that those servers
    /// have in any case.
    fn follow(&mut self, earlier: &Group) {
        let health_alike = self.health.is_some() && self.health == earlier.health;
        for index in 0..self.servers.len() {
            if let Some(old) = counterpart(&self.servers, index, &earlier.servers) {
                self.servers[index].follow(old, health_alike);
            }
        }
    }

    /// How many servers of this group are the same as one of `earlier` and do not go on counting its failures.
    fn anew(&self, earlier: &Group) -> usize {
        self.servers
            .iter()
            .enumerate()
            .filter(|&(index, server)| {
                counterpart(&self.servers, index, &earlier.servers)
                    .is_some_and(|old| !server.continues(old))
            })
            .count()
    }

    /// How many servers of this group are the same as one of `earlier`, which the checks found unhealthy, and do not go
    /// on with that.
    fn health_anew(&self, earlier: &Group) -> usize {
        self.servers
            .iter()
            .enumerate()
            .filter(|&(index, server)| {
                counterpart(&self.servers, index, &earlier.servers)
                    .is_some_and(|old| old.unhealthy() && !server.continues_checks(old))
            })
            .count()
    }

    /// How many servers of this group that are drained or have a weight that was set are not the same as one of `new`,
    /// the group that replaces it (none: there is no such group).
    fn dropped(&self, new: Option<&Group>) -> usize {
        self.servers
            .iter()
            .enumerate()
            .filter(|&(index, server)| {
                server.operated()
                    && new
                        .is_none_or(|new| counterpart(&self.servers, index, &new.servers).is_none())
            })
            .count()
    }

    /// The number of servers: a request tries each of them once at most.
    pub(super) fn len(&self) -> usize {
        self.servers.len()
    }

    pub(super) fn server(&self, index: usize) -> &Server {
        &self.servers[index]
    }

    /// Milliseconds from the start that the times of the servers are counted from (`Upstreams::following`) to `at`.
    fn since(&self, at: Instant) -> u64 {
        u64::try_from(at.saturating_duration_since(self.born).as_millis()).unwrap_or(u64::MAX)
    }

    /// Whether the server can be used at `now`: it is not drained, the checks have not found it unhealthy, and it is
    /// not left out for its failures, which the only server of a group never is.
    fn usable(&self, index: usize, now: u64) -> bool {
        let server = &self.servers[index];
        !server.drained() && !server.unhealthy() && (self.servers.len() == 1 || server.up(now))
    }

    /// The key of a request from `client` with these `fields`, as the group takes it, if it is a `hash` group and the
    /// request has one.
    pub(super) fn key(&self, client: IpAddr, fields: &HeaderMap) -> Option<Key> {
        self.method.key(client, fields)
    }

    /// The server that the cookie of a request with these `fields`, as the client sent them, names, if the group has
    /// `sticky` and the request has a cookie that fits.
    pub(super) fn pinned(&self, fields: &HeaderMap) -> Option<Pinned> {
        self.sticky.as_ref()?.read(fields, unix_secs())
    }

    /// Makes the head of the answer of the server at `index`, whose `fields` are those of the upstream, carry the
    /// cookie of the group if it has `sticky` (see `select`). `pinned` is what `pinned` gave for the request, and
    /// `https` tells that the listener ended TLS.
    pub(super) fn stick(
        &self,
        fields: &mut HeaderMap,
        index: usize,
        pinned: Option<&Pinned>,
        https: bool,
    ) {
        if let Some(sticky) = &self.sticky {
            sticky.stick(fields, index, pinned, https, unix_secs());
        }
    }

    /// The server to try next, among those that can be used at `now` and are not in `tried`, the `backup` servers only
    /// when no other can be chosen. The first try is made on the server that the cookie of the request names (`pinned`)
    /// if it is one of those, and otherwise as the `balance` of the group says, with `key` the key of the request for a
    /// `hash` group; the later ones are chosen by weight.
    pub(super) fn pick(
        &self,
        tried: Tried,
        now: Instant,
        key: Option<&Key>,
        pinned: Option<&Pinned>,
    ) -> Option<usize> {
        let now = self.since(now);
        let may = |index: usize| !tried.has(index) && self.usable(index, now);
        let weight = |index: usize| self.servers[index].weight();
        if tried.is_empty() {
            if let Some(index) = pinned.and_then(|pinned| pinned.pick(&self.turn, may)) {
                return Some(index);
            }
            let in_use = |index: usize| self.servers[index].in_use();
            self.method.first(&self.turn, may, weight, in_use, key)
        } else {
            self.turn.pick(may, weight)
        }
    }

    /// Counts a failure of the server at `index`, at `now`.
    pub(super) fn fail(&self, index: usize, now: Instant) {
        self.failures.fetch_add(1, Ordering::Relaxed);
        self.servers[index].fail(self.since(now));
    }

    /// The failures of all the servers since the start.
    pub fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }

    /// Whether the server at `index` is left out at the moment, for the tests.
    #[cfg(test)]
    pub(crate) fn left_out(&self, index: usize) -> bool {
        !self.servers[index].up(self.since(Instant::now()))
    }
}

#[cfg(test)]
mod tests;
