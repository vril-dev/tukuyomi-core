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
    AdminConfig, ForwardConfig, Keep, PolicyConfig, ProxyConfig, StatusConfig, addresses,
};
use crate::forward::group::{Probes, Secret};
use crate::inbound::challenge::Challenge;
use crate::inbound::conn::{Ctx, Setup, Shared, SharedSetup};
use crate::inbound::session::{self, RequestIds};
use crate::inbound::transport::accept::{Acceptor, Arrival};
use crate::inbound::transport::tls::Tls;
use crate::inspect::driver::{self, Driver, Ingress, Limits, Msg, Start};
use crate::inspect::engines::Gates;
use crate::log::Log;
use crate::log::counters::{Counters, SwitchResult};
use crate::managed::Hold;
use crate::rules::switch::Switcher;

/// The runtime part: handlers, driver, the wait for ready, serving, and the stop. The holds of the switcher and of the
/// reloader live to the end, so the generations and the managed version in use are held until the stop is over.
// One argument for each part of what the configuration, the rules store and the logger give; a struct of them would
// only repeat their names.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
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
    path: PathBuf,
    sha256: [u8; 32],
    managed: Option<[u8; 32]>,
    hold: Option<Hold>,
    fixed: Fixed,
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
    let (wait_queue, kill_grace) = match starts.first() {
        Some(start) => (start.kernel.wait_queue, start.kernel.kill_grace),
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
    let gates = Gates::new(wait_queue);
    let default_engine = switcher.default_engine();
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
                &sticky,
                None,
            )
            .with_managed(managed),
        ),
        sticky,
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
            proxy.max_buffered_bytes,
            state,
            readiness.clone(),
        );
        waits.status = Some(status::serve(listener, Arc::new(view)));
    }
    let cause = until_stop(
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
    let acceptor = match Acceptor::bind(&listeners, permits, shared.ingress.clone()).await {
        Ok(acceptor) => acceptor,
        Err(_) => return Cause::Bind,
    };
    waits.accept = Some(acceptor);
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

pub(super) fn note_joined(done: Result<(), JoinError>, log: &Log) {
    if let Err(e) = done
        && e.is_panic()
    {
        log.line("connection: a connection panicked");
    }
}
