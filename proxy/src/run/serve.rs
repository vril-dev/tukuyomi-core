//! The runtime part of the start: the signal handlers, the status listener, the control socket, the driver, the wait
//! for the kernel to be ready, the listeners, and the accept side until something asks for a stop.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::SyncSender;

use tokio::sync::Semaphore;
use tokio::task::{JoinError, JoinSet};
use tokio::time::Instant;

use super::notify::Notify;
use super::reload::{
    Fixed, Reloader, continue_reload, control_order, control_while_starting, reload,
};
use super::signals::{Event, Signals, Waits};
use super::status::{self, Readiness, View};
use super::stop::{Cause, stop};
use super::{EXIT_FAILED, control};
use crate::config::{
    AdminConfig, CaptureMode, ForwardConfig, Keep, MAX_LISTENERS, PolicyConfig, ProxyConfig,
    StatusConfig, addresses,
};
use crate::forward::group::{Probes, Secret};
use crate::inbound::challenge::Challenge;
use crate::inbound::conn::{Ctx, Setup, Shared, SharedSetup};
use crate::inbound::http3::{self, Endpoints, Fault};
use crate::inbound::session::{self, RequestIds};
use crate::inbound::transport::accept::inherited::Sockets;
use crate::inbound::transport::accept::{Acceptor, Arrival};
use crate::inbound::transport::tls::Tls;
use crate::inspect::driver::{self, Driver, Ingress, Limits, Msg, Start};
use crate::inspect::engines::Gates;
use crate::log::Log;
use crate::log::capture::Captures;
use crate::log::counters::{Counters, SwitchResult};
use crate::managed::Hold;
use crate::policy::reputation::{self, Reputation};
use crate::rules::switch::Switcher;

/// The runtime part: handlers, driver, the wait for ready, serving, and the stop. The holds of the switcher and of the
/// reloader live to the end, so the generations and the managed version in use are held until the stop is over.
// One argument for each part of what the configuration, the rules store and the logger give; a struct of them would
// only repeat their names.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    inherited: Option<Sockets>,
    proxy: ProxyConfig,
    forward: ForwardConfig,
    tls: Tls,
    challenge: Option<Challenge>,
    starts: Vec<Start>,
    mut switcher: Switcher,
    ids: RequestIds,
    sticky: Secret,
    status: Option<StatusConfig>,
    admin: Option<AdminConfig>,
    policy: PolicyConfig,
    keep: Keep,
    capture: CaptureMode,
    path: PathBuf,
    sha256: [u8; 32],
    managed: Option<[u8; 32]>,
    hold: Option<Hold>,
    fixed: Fixed,
    reputation: Option<Reputation>,
    captures: Option<Captures>,
    log: Log,
) -> u8 {
    let signals = match Signals::install() {
        Ok(signals) => signals,
        Err(_) => {
            log.line("start: cannot install the signal handlers");
            return EXIT_FAILED;
        }
    };
    let notify = Notify::from_env(&log);
    // The status listener is bound before the driver starts, so an address that cannot be bound ends the start before
    // the inspector runs.
    let status_listener = match status {
        Some(config) => match status::bind(config.listen).await {
            Ok(listener) => Some(listener),
            Err(_) => {
                log.line("start: the status address cannot be bound");
                return EXIT_FAILED;
            }
        },
        None => None,
    };
    // The control socket is bound at the same place and for the same reason.
    let control_socket = match admin {
        Some(config) => match control::bind(&config.control) {
            Ok(bound) => Some(bound),
            Err(why) => {
                log.line(&format!("start: control socket refused: {why}"));
                return EXIT_FAILED;
            }
        },
        None => None,
    };
    // The kernel values that every engine has alike (the configuration gives one set of them); `starts` is not empty.
    let (wait_queue, slots, kill_grace) = match starts.first() {
        Some(start) => (
            start.kernel.wait_queue,
            start.kernel.slots,
            start.kernel.kill_grace,
        ),
        None => {
            log.line("start: cannot start the driver: no engine to start");
            return EXIT_FAILED;
        }
    };
    let limits = Limits {
        slice: proxy.drive_slice,
        ready_wait: proxy.ready_wait,
        stop_inspect: proxy.stop_inspect,
    };
    // The connections read the routes of the generation that serves each engine and take the inspection permits of
    // the engine of their upstream group; the driver replaces the routes when another generation takes over.
    let response_queue = fixed.response_queue();
    let wait_queue = wait_queue.saturating_sub(response_queue);
    let gates = Gates::new(wait_queue, response_queue, slots);
    let default_engine = switcher.default_engine();
    // The thread that follows the choice of the reputation store starts before the driver, so a start that cannot have
    // it ends before the inspector runs.
    let reputation = reputation.map(Arc::new);
    if let Some(reputation) = &reputation
        && let Err(why) = reputation::watch(reputation, &log)
    {
        log.line(&format!("start: {why}"));
        return EXIT_FAILED;
    }
    let driver = match driver::start(starts, gates.clone(), limits, log.clone()) {
        Ok(driver) => driver,
        Err(text) => {
            log.line(&format!("start: cannot start the driver: {text}"));
            return EXIT_FAILED;
        }
    };
    let Driver {
        ingress,
        ready,
        failed,
        end,
        state,
    } = driver;
    let mut waits = Waits::new(signals, ready, failed, end);
    // What the connections share. They take a sender from its handle for every request, and the stop closes it. Each
    // connection takes the setup that is current when it starts.
    let shared = Arc::new(Shared {
        budget: Arc::new(Semaphore::new(proxy.max_buffered_bytes)),
        gates,
        log: log.clone(),
        captures,
        ingress: Arc::new(Ingress::new(ingress.clone())),
        ids,
        counters: Counters::start(),
        setup: SharedSetup::new(
            Setup::new(
                proxy.clone(),
                sha256,
                &forward,
                tls,
                challenge,
                policy,
                keep,
                capture,
                &sticky,
                None,
            )
            .with_managed(managed),
        ),
        sticky,
        reputation,
    });
    let mut reloader = Reloader::new(path, fixed, hold, state.clone());
    let readiness = Arc::new(Readiness::new());
    if let Some(bound) = control_socket {
        let switch_wait = proxy.ready_wait.saturating_add(control::SWITCH_MARGIN);
        waits.control = Some(control::serve(
            bound,
            state.clone(),
            default_engine,
            readiness.clone(),
            switch_wait,
            shared.setup.clone(),
            log.clone(),
        ));
    }
    if let Some(listener) = status_listener {
        let view = View::new(
            shared.clone(),
            wait_queue,
            response_queue,
            proxy.max_buffered_bytes,
            state,
            readiness.clone(),
        );
        waits.status = Some(status::serve(listener, Arc::new(view)));
    }
    let cause = until_stop(
        inherited,
        &mut waits,
        &shared,
        &proxy,
        &ingress,
        &mut switcher,
        &mut reloader,
        &readiness,
        &notify,
    )
    .await;
    // The first cause of a stop: the status listener and the service manager are told before the stop begins.
    readiness.stopping();
    notify.stopping(&log);
    stop(
        waits,
        cause,
        ingress,
        &shared.ingress,
        &proxy,
        kill_grace,
        &log,
    )
    .await
}

/// Waits for the kernel, binds, and accepts until something asks for a stop. Returns that cause. Once the listeners
/// are bound `readiness` and `notify` say so. The wait for the kernel and the number of connections are those of
/// `proxy`, which hold for the life of the process; the listeners are those of the setup that is current when they
/// are bound, and a reading of the configuration file again can add, remove and reorder them.
// One argument for each part of what the loop waits for and carries out; a struct of them would only repeat their
// names.
#[allow(clippy::too_many_arguments)]
async fn until_stop(
    inherited: Option<Sockets>,
    waits: &mut Waits,
    shared: &Arc<Shared>,
    proxy: &ProxyConfig,
    ingress: &SyncSender<Msg>,
    switcher: &mut Switcher,
    reloader: &mut Reloader,
    readiness: &Readiness,
    notify: &Notify,
) -> Cause {
    let log = &shared.log;
    let Some(ready_by) = Instant::now().checked_add(proxy.ready_wait) else {
        return Cause::Late;
    };
    loop {
        match waits.wait(Some(ready_by)).await {
            Event::Ready(Ok(())) => break,
            Event::Configuration => log.line("reload: configuration ignored while starting"),
            Event::Reload => log.line("reload: ignored while starting"),
            Event::Certificates => log.line("reload: certificates ignored while starting"),
            Event::Control(order) => control_while_starting(order, waits, switcher, shared),
            event => {
                if let Some(cause) = Cause::of(event) {
                    return cause;
                }
            }
        }
    }
    log.line("start: the kernel is ready");

    let permits = Arc::new(Semaphore::new(proxy.max_conns));
    let listeners = addresses(&shared.setup.current().cfg.listeners);
    // Sockets that were passed are bound and listening already: the clients that came while the kernel started are in
    // their backlog, and are accepted from here on.
    let acceptor = match inherited {
        Some(sockets) => {
            match Acceptor::inherited(sockets, permits.clone(), shared.ingress.clone()) {
                Ok(acceptor) => acceptor,
                Err(_) => return Cause::Passed,
            }
        }
        None => match Acceptor::bind(&listeners, permits.clone(), shared.ingress.clone()).await {
            Ok(acceptor) => acceptor,
            Err(_) => return Cause::Bind,
        },
    };
    // The UDP sockets of the listeners that have `http3` are bound after those of TCP. A failure ends the start, and
    // the sockets of TCP that are bound are closed with the acceptor.
    let (spawner, tasks) =
        http3::runtime(proxy.max_conns.saturating_add(MAX_LISTENERS), log.clone());
    let mut quic = Endpoints::new(permits, spawner);
    {
        let setup = shared.setup.current();
        match quic.bind_new(&setup.cfg.listeners) {
            Ok(opened) => quic.arrange(&setup.cfg.listeners, &setup.tls, opened),
            Err(Fault::Bind(_)) => return Cause::Bind,
            Err(Fault::Random) => return Cause::Random,
        }
    }
    waits.accept = Some(acceptor);
    waits.quic = Some(quic);
    waits.quic_tasks = Some(tasks);
    readiness.bound();
    log.line("start: listening");
    notify.ready(log);
    // The servers are not checked before the proxy listens: until then they are all taken to be healthy.
    waits.probes = Some(Probes::start(&shared.setup.current()));

    loop {
        match waits.wait(None).await {
            Event::Conn(arrival) => spawn_connection(&mut waits.conns, arrival, shared, log),
            Event::AcceptErr(Some(errno)) => log.line(&format!("accept: failed, errno {errno}")),
            Event::AcceptErr(None) => log.line("accept: failed"),
            Event::Joined(done) => note_joined(done, log),
            Event::Quic(accepted) => quic_accepted(accepted, &mut waits.conns, shared, log),
            Event::QuicJoined(done) => http3::panicked(done, log),
            Event::Configuration => reloader.hangup(waits, shared),
            Event::Configured(parts) => reloader.answered(parts, waits, shared).await,
            Event::ConfigurationLost => reloader.unanswered(waits, shared),
            Event::Reload => reload(waits, switcher, ingress, &shared.counters, log),
            Event::Certificates => reloader.certificates(waits, shared),
            Event::Control(order) => {
                control_order(order, waits, switcher, reloader, ingress, shared);
            }
            Event::Switched { engine, switched } => {
                shared.counters.add_switch(if switched {
                    SwitchResult::Switched
                } else {
                    SwitchResult::Failed
                });
                switcher.finish(switched);
                if let Some(control) = waits.control.as_mut() {
                    control.switch_ended(engine, switched, switcher.running(engine), log);
                }
                // The next engine of a SIGUSR1 that is waiting for this switch to end is switched now.
                continue_reload(waits, switcher, ingress, &shared.counters, log);
            }
            event => {
                if let Some(cause) = Cause::of(event) {
                    return cause;
                }
            }
        }
    }
}

/// Starts one connection, with the setup that is current now, which it keeps to its end. The permit lives as long as
/// the connection and goes back when it ends or is aborted; so does the count of the connections that are open.
fn spawn_connection(conns: &mut JoinSet<()>, arrival: Arrival, shared: &Arc<Shared>, log: &Log) {
    shared.counters.accepted.add();
    let Arrival {
        sock,
        peer,
        permit,
        listener,
    } = arrival;
    let local = match (sock.set_nodelay(true), sock.local_addr()) {
        (Ok(()), Ok(local)) => local,
        _ => {
            log.line("accept: the connection is not usable");
            return;
        }
    };
    let ctx = Arc::new(Ctx {
        shared: shared.clone(),
        setup: shared.setup.current(),
    });
    let counted = shared.counters.open.count();
    conns.spawn(async move {
        let _permit = permit;
        let _counted = counted;
        session::serve_on(sock, peer, local, ctx, listener).await;
    });
}

/// What the accept side of QUIC has: a connection that is started as one of TCP is, what is counted of an attempt that
/// was turned away or could not be accepted, and a line for an endpoint that ended.
fn quic_accepted(
    accepted: http3::Accepted,
    conns: &mut JoinSet<()>,
    shared: &Arc<Shared>,
    log: &Log,
) {
    match accepted {
        http3::Accepted::Conn(arrival) => spawn_quic(conns, arrival, shared),
        http3::Accepted::Retried => shared.counters.quic_retries.add(),
        http3::Accepted::Refused => shared.counters.quic_refusals.add(),
        // The refusal of an endpoint that leaves is not one for want of a permit, and is not counted.
        http3::Accepted::Leaving => {}
        http3::Accepted::Failed(failure) => http3::failed(&failure, shared),
        http3::Accepted::Lost(address) => {
            log.line(&format!("accept: the quic endpoint at {address} ended"));
        }
    }
}

/// What a connection of QUIC holds, with the setup that is current now.
fn quic_ctx(shared: &Arc<Shared>) -> Arc<Ctx> {
    Arc::new(Ctx {
        shared: shared.clone(),
        setup: shared.setup.current(),
    })
}

/// Starts one connection of QUIC, as `spawn_connection` starts one of TCP: with the setup that is current now, which
/// it keeps to its end, and the permits that go back when it ends or is aborted.
fn spawn_quic(conns: &mut JoinSet<()>, arrival: http3::Arrival, shared: &Arc<Shared>) {
    shared.counters.accepted.add();
    let http3::Arrival {
        connecting,
        peer,
        permit,
        unvalidated,
        listener,
    } = arrival;
    let ctx = quic_ctx(shared);
    let counted = shared.counters.open.count();
    conns.spawn(async move {
        let _permit = permit;
        let _counted = counted;
        http3::serve(connecting, peer, ctx, listener, unvalidated).await;
    });
}

pub(super) fn note_joined(done: Result<(), JoinError>, log: &Log) {
    if let Err(e) = done
        && e.is_panic()
    {
        log.line("connection: a connection panicked");
    }
}
