//! The control socket: how another process of this user (the admin process) asks the proxy for its state and for the
//! state of its upstream groups, to switch an engine to the generation of rules that the rules store chooses for it,
//! to read the configuration again with a managed version, and to drain a server of an upstream group, set its weight
//! or clear its failures. The path is `admin.control` of the configuration.
//!
//! The socket is bound after `prepare` and before the driver starts, so a path that cannot be used ends the start
//! before the inspector runs. Its directory must be a real directory owned by this user without group or other bits:
//! that keeps others away from the socket also in the moment between its making and the setting of its mode to
//! 0600. A file at the path is removed only if it is a socket of this user that nobody listens at (what a process
//! that was killed leaves: a connection to it is refused); a socket that takes a connection has a process behind
//! it, and that ends the start, as anything else does. The socket is served from when the driver has started until
//! the first cause of a stop; then it is closed and its file removed, but only if the file is still the one that was
//! made. Nothing but the mode of the file tells clients apart: every process of this user can use it.
//!
//! At most 4 connections are served at once; one that finds no place is accepted and closed. A client sends one line
//! of JSON of at most 4 KiB within 2 s, gets one line of JSON (2 s to write it) and is closed. A client that sends no
//! line in time, or goes away, gets no answer. The ops are carried out by the main loop (`Order`), which owns the
//! switcher and the reading of the configuration. `{"op":"status"}` is answered with
//! `{"generation":..,"mode":..,"engine":..,"phase":..,"switching":..,"reloading":..,"ready":..}`: the 64 digits of the
//! generation that serves the default engine, what its rules do (`block` or `detect`), that engine (`coraza` or
//! `modsecurity`), the phase of its kernel (`starting`, `ready`, `stopping`, `stopped` or `failed`), whether a switch
//! is under way, whether a reading of the configuration file again is under way (of SIGHUP or of a reload order), and
//! whether `/readyz` says `ready`. The same object has `engines`, the state of every engine that runs, in the order of
//! their names: `[{"engine":..,"generation":..,"mode":..,"phase":..}, ..]`, in the words of the fields above. An answer
//! without `engines` is the answer of a proxy of an older version, which runs one engine for everything. The same
//! object holds the figures of the proxy: `uptime_ms` (the milliseconds since the proxy started), `requests` (the
//! requests of every class of the records, `closed` included, which got no answer, and those of a route that writes no
//! record for them), `blocked` (the requests a rule blocked), `policy_refused` (the requests the access list, the list of the
//! reputation store or the rate limit turned away), `upstream_failures` (the failures of the servers of every upstream group of the
//! configuration in force; they start from 0 when a reading of the configuration file again replaces it, as they do in
//! `/metrics`), `config` (the 64 digits of the SHA-256 of the configuration file in force), `managed` (the 64 digits of
//! the name of the managed version in force, or `null` for a file without `managed`), `resolve_timeout_ms` (the
//! `forward.resolve_timeout_ms` of the configuration in force) and `config_reloads` (`{"replaced":..,"refused":..}`,
//! the readings of the configuration file again by how they ended). The counts are those that `/metrics` shows; an
//! answer without the figures is the answer of an older proxy. A proxy whose configuration has a `reputation_store`
//! adds `reputation` after them (`{"enabled":..,"applied":..,"age_ms":..,"stale":..}`): whether the configuration or
//! some host policy has `reputation` on, the 64 digits of the SHA-256 of the list in use (`null` while none is in use),
//! and the milliseconds since the store said that this list is the chosen one and whether that is `max_age_ms` or more
//! (`null` and `null` when no list is in use or the clock is before that time); a proxy without a `reputation_store`
//! leaves the key out.
//! `{"op":"switch","engine"?:"<engine>","expect":"<64 digits>"}` reads the rules store for the engine (the default
//! engine if the order names none), and if the generation it chooses is not `expect` it does nothing and answers
//! `refused` (`current changed`). Otherwise it does what SIGUSR1 does for that engine, which starts the engine if it
//! does not run, and answers when the switch has ended, `{"result":..,"generation":..}` with the generation that serves
//! the engine then (`null` if the engine does not run) and, when the result is not `switched`, a `reason`: `unchanged`
//! (`already serving`), `refused` (`current changed`, `store refused`), `failed` (`driver did not take the order`,
//! `not switched`) or `busy` (`starting`, `switch under way`, `too many orders`, `stopping`). A switch is waited for as
//! long as the kernel may take to be ready and a margin; a client that has waited that long gets `busy` and
//! `switch under way`, and the switch goes on.
//! `{"op":"reload","managed":"<64 digits>"}` reads the configuration file again as SIGHUP does (see `reload`), with the
//! managed version of that name in the place of the one that the managed store chooses: its record `current` is not
//! read. The version is read again also when it is the one in force. The order gives the user of the socket no power
//! that the user has not got already by writing `current` and sending SIGHUP, and the name can only be 64 digits, from
//! which the path in the store is made again. The order is answered when the reading has ended, and every answer to it
//! has the managed version in force then, `managed` (64 digits, or `null`): `{"result":"replaced","config":..,
//! "managed":..}` with the SHA-256 of the main file and the version that now serve; `{"result":"refused","reason":..,
//! "detail":..,"managed":..}`, nothing replaced, with the part that refused (`configuration`, `version`, `store`,
//! `upstream`, `tls`, `fixed`, `listener` or `thread`, see `start::Reason`) and the sentence of its record line, or
//! `unmanaged` and `the configuration in force has no managed object`, which is answered before anything else is
//! looked at and starts no reading; or `{"result":"busy","reason":..,"managed":..}` with `starting`, `reload under way`
//! (a reading of SIGHUP or of another order is under way), `too many orders` or `stopping`. A reading is waited for as
//! long as the names of the configuration in force may take to be looked up (`resolve_timeout`) and the margin; a
//! client that has waited that long gets `busy` and `reload under way`, and the reading goes on.
//! `{"op":"upstreams","page":<n>}` and `{"op":"servers","group":"<name>","page":<n>}` tell how the upstream groups of
//! the configuration in force, and the servers of one of them, are doing (the way to the admin process is not one of
//! the groups: it is left out, and its name has not the form of the name of a group, so it cannot be asked for). Both
//! only read, write no record line and give the user of the socket no power that it has not got already: what they show
//! of the groups and the servers is written in the configuration file, which the user can read (what `drain`,
//! `weight_override` and `health` show is not, but it is what an operator of the admin process set and what the checks
//! of the proxy found of its servers, which `/metrics` shows as well). `page` is a whole
//! number from 0 to 63 (more is `bad page`; a number with a sign or a fraction, or text, is not read as a number, and
//! the line is `malformed request`), `group` has the form of the name of a group (`bad group`; a group that the
//! configuration in force does not have is `unknown group`), and a line has the keys of its op and no others.
//! `upstreams` gives the groups in the order of the configuration, 16 to a page:
//! `{"groups":..,"pages":..,"page":..,"config":..,"managed":..,"replaced":..,"uptime_ms":..,"upstreams":[{"name",
//! "balance","servers","usable","in_progress"}, ..]}`, with the number of groups and of pages (a page after the last
//! has no group, and the counts are right), and for each group its `balance` (`round_robin`, `least_conn` or `hash`),
//! the number of its servers, how many of them can be chosen now and how many requests they all have (a sum stops at
//! the greatest number). `servers` gives the servers of the group, in the order of the group (that of its addresses
//! once its names are looked up), 7 to a page: `{"group":..,"balance":..,"servers":..,"pages":..,"page":..,"config":..,
//! "managed":..,"replaced":..,"uptime_ms":..,"entries":[{"index","address","weight","weight_override","backup",
//! "max_fails","fail_timeout_ms","drain","usable","excluded_ms","fails","in_progress","health"}, ..]}`; what the fields
//! of a server say is told at `forward::group` (`snapshot`): `weight` is the weight of the configuration and
//! `weight_override` the one that an operator set (1 to 100, or `null`), `drain` is whether an operator drained the
//! server, `usable` is false for a drained server and for one that the checks found unhealthy whatever else is so, and
//! `health` is `null` for a server of a group that has no `health`, else `{"down","streak","status","reason",
//! "checked_ms"}`: whether the checks found the server unhealthy, how many checks in a row went against that (0 to
//! 100), the status of the last check or `null`, how it went (`ok`, `status`, `connect`, `send`, `head`, `invalid` or
//! `timeout`) and how many milliseconds ago it ended, the last two `null` for a server that was not checked yet. Each
//! answer says which configuration it was
//! read from, all of it from the one that is in force when the main loop answers: `config` and `managed` as in a
//! status, `replaced` (the readings of the configuration file again that have replaced the configuration since the
//! proxy started, as `config_reloads` of a status counts them: two readings of the same file give the same digits, and
//! are told apart by it) and `uptime_ms` (it falls when the proxy is started again). The answer is at most `LINE_MAX`
//! bytes when every number has its greatest value, every name its longest form and every address a scope, which is why
//! a page of the servers has 7 of them. Both are answered before the listeners are bound, as a status is.
//! `{"op":"drain","group":"<name>","index":<n>,"address":"<address>","replaced":<n>,"drain":true|false}`,
//! `{"op":"weight","group":..,"index":..,"address":..,"replaced":..,"weight":<1 to 100>|null}` and
//! `{"op":"clear","group":..,"index":..,"address":..,"replaced":..}` act on one server of a group of the configuration
//! in force. `drain` drains the server, so that it is chosen for no new request (a `backup` server too, and the only
//! server of a group, whose requests are then answered 502; the requests that it has, the tunnels and the connections
//! that wait are not cut), or takes the drain away; `weight` sets the weight that the choice goes by in place of the
//! weight of the configuration, or with `null` takes it away, and the weighted round robin of the group begins again;
//! `clear` clears the failures that count against the server and the time until which it is left out (nothing is to be
//! done for a server with a `max_fails` of 0, and the answer is `done` all the same). The three do not touch one
//! another's state, nor what the checks found of the server (an unhealthy server is not chosen again by `clear`). A
//! line has all the keys of its op and no others, and a `weight` line without the key `weight` is
//! `malformed request`: it is not read as one that takes the weight away (a `drain` of `null` is not read either).
//! `group` has the form of the name of a group (`bad group`), `index` is a whole number from 0 to 63 (`bad index`; as
//! `page`, a number with a sign or a fraction, or text, is `malformed request`), `address` is an IP address and a port
//! (`bad address`), `weight` is a whole number from 1 to 100 or `null` (`bad weight`) and `replaced` is a whole number.
//! The server is named by `group`, `index` (its place in the group, as `servers` shows it) and `address` (the form that
//! `servers` shows, with an IPv4 address written as IPv6 as the IPv4 address), and the order is done only if `replaced`
//! is the number of the readings of the configuration file again that have replaced the configuration so far, as the
//! answers about the groups tell it, and the group has a server at that place with that address; if not, nothing is
//! done and the answer is `{"result":"refused","reason":..}` with `configuration changed` (looked at first), `unknown
//! group` or `server changed`. A proxy that is started again counts from 0, so an order that was made before then is
//! done if the server at that place has that address. A done order is `{"result":"done","replaced":..}`. The orders
//! come one after the other from the main loop, which takes the setup in force and does the order in a single step, so
//! no reading of the configuration comes between the check and the change. The main loop does not do an order that
//! nobody waits for any more (the connection gave up with `busy`, or went away): it writes `dropped` for it in the
//! records and nothing is changed, so a client that was told `busy` does not find the order done later. An order that
//! is done is never answered `busy`: the proxy runs on one thread, so the main loop does an order between two steps of
//! the connection, and the connection takes an answer that was sent before it gave up waiting. A client that gives up
//! before the proxy does is not seen, for the connection does not look at the client while it waits for the main loop:
//! the order is done and its answer has nobody to go to. Each order sets an absolute value, so it may be read again
//! and sent again. `{"result":"busy","reason":..}` is the answer when the order was not taken or its end was not
//! waited for: `starting` (before the listeners are bound), `too many orders`, `stopping`, or `no answer` (the main
//! loop did not answer within 2 s). What these orders do is kept by the proxy as long as it runs, through every
//! reading of the configuration (see `forward::group`), and is gone when it stops. These orders give the user of the
//! socket a power that the others do not: to make no server of a group chosen,
//! so that the requests of the routes that go to it are answered 502, and to steer the requests of a group to the
//! servers that the user likes, by a weight or a drain, whatever the configuration file says. With `managed`, the user
//! already has a power near that: it can write `current` in the managed store and send SIGHUP, which puts in force a
//! version whose groups have servers that cannot be used. Without `managed` it is new for a user who cannot write the
//! configuration file. The inspector process runs as the same user, but it cannot send these orders: it restricts
//! itself before it reads a request, and the seccomp filter of that restriction makes `socket`, `socketpair` and
//! `io_uring_setup` fail, so it can make no socket to connect to this one, and the only socket that it holds is its
//! connection to the proxy. Any other process of this user, which does not restrict itself in this way (the admin
//! process, the records shipper, a command), can send these orders if it knows the path.
//! A line that is not a request gets `{"result":"error","reason":..}` with `line too long`, `malformed request`,
//! `unknown op`, `bad expect`, `bad engine`, `bad managed`, `bad page`, `bad group`, `bad index`, `bad address`, `bad
//! weight` or `unknown group`, and a status or a question about the groups that the main loop does not answer within 2
//! s gets `no answer`. Each answer to a switch order, a reload order or an operation on a server is one line in the
//! records (`control: switch ..`, `control: reload <64 digits>: <result> (<reason>)`, `control: drain upstream <group>
//! server <index> <address>: on|off (<result>[ <reason>])`, `control: weight upstream ..: <1 to 100>|none (..)`,
//! `control: clear upstream ..: (..)`), the busy answers of the connection itself included (the queue of orders is
//! full, the wait is over, the order was dropped); an order that gets such an answer and then ends gets a second line
//! when it ends. A line that is an error before it is an order (`bad group` and the like) gets no record line.

use std::fs;
use std::future::poll_fn;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};
use tukuyomi_kernel::{Engine, Phase};

use self::answer::{EngineLine, reload_line, switch_line};
use self::operate::record_line;
use self::order::{Ask, SwitchOrder, parse};
use super::host;
use super::start::Refusal;
use super::status::Readiness;
use crate::inbound::conn::{Setup, SharedSetup};
use crate::inbound::session::send_and_close;
use crate::inspect::engines::States;
use crate::log::Log;
use crate::rules::bundle::Fingerprint;

mod answer;
mod operate;
mod order;

pub(super) use self::answer::{Answer, Figures, Mark, Outcome, Reloaded, ReputationFigures};
pub(super) use self::operate::{OperateOrder, Operated};
// For the tests of `reload`, which make orders by the name of a group and operations on its servers.
#[cfg(test)]
pub(super) use self::operate::Operation;
#[cfg(test)]
pub(super) use self::order::GroupName;
pub(super) use self::order::{Order, ReloadOrder};

/// The most connections served at once; another one is accepted and closed.
const SEATS: usize = 4;
/// The most bytes of a line, its line feed included.
const LINE_MAX: usize = 4096;
/// The time for the line, and the time to write the answer.
const READ_WAIT: Duration = Duration::from_secs(2);
const WRITE_WAIT: Duration = Duration::from_secs(2);
/// The time a switch is waited for besides the time the kernel may take to be ready, and a reading of the
/// configuration besides the time the names of its servers may take to be looked up.
pub(super) const SWITCH_MARGIN: Duration = Duration::from_secs(5);
/// The pause after an accept failed.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// The word for the phase of a kernel.
fn phase_word(phase: Phase) -> &'static str {
    match phase {
        Phase::Starting => "starting",
        Phase::Ready => "ready",
        Phase::Stopping => "stopping",
        Phase::Stopped => "stopped",
        Phase::Failed(_) => "failed",
    }
}

/// The file of the socket, which is removed when this is dropped, if it is still the file that was made (the same
/// device and inode).
struct Guard {
    path: PathBuf,
    id: (u64, u64),
}

impl Drop for Guard {
    fn drop(&mut self) {
        let ours = fs::symlink_metadata(&self.path)
            .is_ok_and(|meta| (meta.dev(), meta.ino()) == self.id && meta.file_type().is_socket());
        if ours {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// The socket, bound and not yet served.
pub(super) struct Bound {
    listener: UnixListener,
    guard: Guard,
}

/// Looks at the directory, replaces an old socket of this user that nobody listens at, binds the socket and sets its
/// mode to 0600. The runtime has to be entered. A refusal is a sentence.
pub(super) fn bind(path: &Path) -> Result<Bound, &'static str> {
    let uid = host::fs_uid()?;
    let parent = path.parent().ok_or("the path has no directory")?;
    host::private_dir(parent, uid)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() && meta.uid() == uid => {
            match StdStream::connect(path) {
                // A process listens: the file is not taken away from it.
                Ok(_) => return Err("the control socket is in use by another process"),
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path).map_err(|_| "the old socket cannot be removed")?;
                }
                // Anything else: the file stays, and the bind below refuses.
                Err(_) => {}
            }
        }
        Ok(_) => return Err("something other than a socket of this user is at the path"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err("the path cannot be looked at"),
    }
    let listener = UnixListener::bind(path).map_err(|_| "the socket cannot be bound")?;
    // The directory is closed to others, so nobody else can connect before the mode is set.
    let made = fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .and_then(|()| fs::symlink_metadata(path));
    match made {
        Ok(meta) => Ok(Bound {
            listener,
            guard: Guard {
                path: path.to_path_buf(),
                id: (meta.dev(), meta.ino()),
            },
        }),
        Err(_) => {
            let _ = fs::remove_file(path);
            Err("the mode of the socket cannot be set")
        }
    }
}

/// What the connections share.
struct Shared {
    orders: mpsc::Sender<Order>,
    state: watch::Receiver<States>,
    /// The engine of a switch order that names none.
    default_engine: Engine,
    /// How long a switch is waited for.
    switch_wait: Duration,
    /// The setup in force: how long a reading of the configuration is waited for, and the managed version that a busy
    /// answer to a reload order names.
    setup: SharedSetup,
    /// For the record line of a busy answer.
    log: Log,
}

impl Shared {
    /// Hands the request to the main loop and waits for its answer. A reading of the configuration is waited for as
    /// long as the names of the setup in force may take to be looked up, and the margin.
    async fn ask(&self, ask: Ask) -> Answer {
        let (reply, told) = oneshot::channel();
        let (order, wait, late) = match ask {
            Ask::Status => (Order::Status(reply), READ_WAIT, "no answer"),
            Ask::Upstreams(page) => (Order::Upstreams(page, reply), READ_WAIT, "no answer"),
            Ask::Servers(group, page) => {
                (Order::Servers(group, page, reply), READ_WAIT, "no answer")
            }
            Ask::Operate(operation) => (
                Order::Operate(OperateOrder::new(operation, reply)),
                READ_WAIT,
                "no answer",
            ),
            Ask::Switch(engine, expect) => (
                Order::Switch(SwitchOrder {
                    engine: engine.unwrap_or(self.default_engine),
                    expect,
                    reply,
                }),
                self.switch_wait,
                "switch under way",
            ),
            Ask::Reload(managed) => (
                Order::Reload(ReloadOrder { managed, reply }),
                self.setup
                    .current()
                    .resolve_timeout
                    .saturating_add(SWITCH_MARGIN),
                "reload under way",
            ),
        };
        match self.orders.try_send(order) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => return self.busy("too many orders", ask),
            Err(TrySendError::Closed(_)) => return self.busy("stopping", ask),
        }
        match timeout(wait, told).await {
            Ok(Ok(answer)) => answer,
            // The order was dropped: the proxy is stopping.
            Ok(Err(_)) => self.busy("stopping", ask),
            Err(_) => self.busy(late, ask),
        }
    }

    /// The answer of a connection that could not get one from the main loop. A switch order, a reload order and an
    /// operation on a server get their record line as well; a status and the questions about the groups get
    /// `no answer`.
    fn busy(&self, reason: &'static str, ask: Ask) -> Answer {
        match ask {
            Ask::Status | Ask::Upstreams(_) | Ask::Servers(..) => Answer::Error("no answer"),
            Ask::Switch(engine, expect) => {
                let engine = engine.unwrap_or(self.default_engine);
                let generation = self.state.borrow().of(engine).map(|state| state.generation);
                self.log.line(&switch_line(
                    expect,
                    Outcome::Busy,
                    Some(reason),
                    generation,
                ));
                Answer::Switch {
                    outcome: Outcome::Busy,
                    reason: Some(reason),
                    generation,
                }
            }
            Ask::Reload(managed) => {
                let reloaded = Reloaded::Busy(reason);
                self.log.line(&reload_line(managed, &reloaded));
                Answer::reload(reloaded, &self.setup.current())
            }
            Ask::Operate(operation) => {
                let operated = Operated::Busy(reason);
                self.log.line(&record_line(&operation, &operated.outcome()));
                Answer::Operated(operated)
            }
        }
    }
}

/// The line the client sent, without its line feed, or why it is not a line. `None`: the client went away. The end of
/// the stream ends a line as well.
async fn read_line(sock: &mut UnixStream) -> Option<Result<Vec<u8>, &'static str>> {
    let mut buf = [0u8; LINE_MAX];
    let mut len = 0;
    loop {
        match sock.read(&mut buf[len..]).await {
            Ok(0) => return (len > 0).then(|| Ok(buf[..len].to_vec())),
            Ok(n) => len += n,
            Err(_) => return None,
        }
        if let Some(end) = buf[..len].iter().position(|&b| b == b'\n') {
            return Some(Ok(buf[..end].to_vec()));
        }
        if len == buf.len() {
            return Some(Err("line too long"));
        }
    }
}

/// Serves one connection: one line, one answer, close.
async fn serve_connection(mut sock: UnixStream, shared: &Shared) {
    let Ok(Some(line)) = timeout(READ_WAIT, read_line(&mut sock)).await else {
        return;
    };
    let answer = match line.and_then(|line| parse(&line)) {
        Ok(ask) => shared.ask(ask).await,
        Err(why) => Answer::Error(why),
    };
    let _ = timeout(
        WRITE_WAIT,
        send_and_close(&mut sock, answer.line().as_bytes()),
    )
    .await;
}

/// Accepts connections for ever; the task ends when `Control` aborts it, and takes its connections with it.
async fn accept(listener: UnixListener, shared: Arc<Shared>) {
    let seats = Arc::new(Semaphore::new(SEATS));
    let mut conns = JoinSet::new();
    loop {
        let accepted = poll_fn(|cx| {
            // A connection that is done is joined here, so the set holds only those that are being served.
            while let Poll::Ready(Some(_)) = conns.poll_join_next(cx) {}
            listener.poll_accept(cx)
        })
        .await;
        match accepted {
            Ok((sock, _)) => match seats.clone().try_acquire_owned() {
                Ok(seat) => {
                    let shared = shared.clone();
                    conns.spawn(async move {
                        let _seat = seat;
                        serve_connection(sock, &shared).await;
                    });
                }
                // No place is free: the connection is closed.
                Err(_) => drop(sock),
            },
            Err(_) => sleep(ACCEPT_PAUSE).await,
        }
    }
}

/// The running socket, the main loop's side of it. Dropping it closes the listener, ends the connections and
/// removes the file of the socket.
pub(super) struct Control {
    task: JoinHandle<()>,
    orders: mpsc::Receiver<Order>,
    state: watch::Receiver<States>,
    /// The engine whose state the fields of a status answer have besides `engines`.
    default_engine: Engine,
    readiness: Arc<Readiness>,
    /// The switch order whose switch is under way.
    asked: Option<SwitchOrder>,
    /// The reload order whose reading of the configuration is under way.
    reload: Option<ReloadOrder>,
    /// Removes the file after the task is aborted: the fields are dropped in order, after `drop`.
    _guard: Guard,
}

impl Drop for Control {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Starts to serve `bound`. A switch is waited for `switch_wait`, and a reading of the configuration as `setup`, the
/// setup in force, says when it is asked for. `default_engine` is the engine of an order that names none. `log` gets
/// the lines of the busy answers of the connections. The runtime has to be entered.
pub(super) fn serve(
    bound: Bound,
    state: watch::Receiver<States>,
    default_engine: Engine,
    readiness: Arc<Readiness>,
    switch_wait: Duration,
    setup: SharedSetup,
    log: Log,
) -> Control {
    let Bound { listener, guard } = bound;
    let (orders, taken) = mpsc::channel(SEATS);
    let shared = Arc::new(Shared {
        orders,
        state: state.clone(),
        default_engine,
        switch_wait,
        setup,
        log,
    });
    Control {
        task: tokio::spawn(accept(listener, shared)),
        orders: taken,
        state,
        default_engine,
        readiness,
        asked: None,
        reload: None,
        _guard: guard,
    }
}

impl Control {
    /// The next order. `None`: the task is gone and no order will come.
    pub(super) fn poll_order(&mut self, cx: &mut Context<'_>) -> Poll<Option<Order>> {
        self.orders.poll_recv(cx)
    }

    /// The answer to a status order. `switching`: a switch is under way; `reloading`: a reading of the configuration
    /// file again. `figures` are read by the caller.
    pub(super) fn status(&self, switching: bool, reloading: bool, figures: Figures) -> Answer {
        let states = *self.state.borrow();
        let Some(lead) = states
            .of(self.default_engine)
            .or_else(|| states.started().next())
        else {
            return Answer::Error("no answer");
        };
        Answer::Status {
            generation: lead.generation,
            mode: lead.mode.name(),
            engine: lead.engine.name(),
            phase: phase_word(lead.phase),
            switching,
            reloading,
            ready: self.readiness.check(&states).is_ok(),
            figures,
            engines: states
                .started()
                .map(|state| EngineLine {
                    engine: state.engine.name(),
                    generation: state.generation,
                    mode: state.mode.name(),
                    phase: phase_word(state.phase),
                })
                .collect(),
        }
    }

    /// The driver has the switch of this order; the answer is given when it ends.
    pub(super) fn hold(&mut self, order: SwitchOrder) {
        self.asked = Some(order);
    }

    /// The driver answered the switch of `engine` that is under way: the order that asked for it, if there is one and
    /// it is for that engine, gets its answer. `serving` is the generation that serves the engine now.
    pub(super) fn switch_ended(
        &mut self,
        engine: Engine,
        switched: bool,
        serving: Option<Fingerprint>,
        log: &Log,
    ) {
        if self
            .asked
            .as_ref()
            .is_some_and(|order| order.engine() != engine)
        {
            return;
        }
        if let Some(order) = self.asked.take() {
            if switched {
                order.finish(Outcome::Switched, None, serving, log);
            } else {
                order.finish(Outcome::Failed, Some("not switched"), serving, log);
            }
        }
    }

    /// The reading of the configuration of this order is under way; the answer is given when it ends.
    pub(super) fn hold_reload(&mut self, order: ReloadOrder) {
        self.reload = Some(order);
    }

    /// A reading of the configuration file again ended, `Ok` if it replaced the configuration: the order that asked
    /// for it, if there is one, gets its answer. `setup` is the setup in force now.
    pub(super) fn reload_ended(&mut self, reading: Result<(), Refusal>, setup: &Setup, log: &Log) {
        if let Some(order) = self.reload.take() {
            let reloaded = match reading {
                Ok(()) => Reloaded::Replaced,
                Err(refusal) => Reloaded::Refused(refusal),
            };
            order.finish(reloaded, setup, log);
        }
    }
}

#[cfg(test)]
mod tests;
