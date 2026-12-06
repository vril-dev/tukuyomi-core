//! A QUIC connection, from the handshake to the close.
//!
//! The handshake has the time that the first head has on TCP (`first_head_by`), counted from the accept; one that
//! fails or is not done in time ends the connection with one record and counts a failure of a QUIC handshake. One that
//! the proxy ends by closing the endpoint under it (the listener left the file, or the stop) has a record that says it
//! was closed by the proxy, and is no failure. The permit of the handshakes of senders that are not verified (see
//! `accept`) is held until the handshake has ended, whatever it came to, and a client that has ended one is taken to
//! be verified (RFC 9000, 8.1).
//!
//! After the handshake the connection is held. It has a `Session` like a connection of TCP (the address that the client
//! has when a stream begins is the one of that request), a control stream of the proxy, a task for each stream that the
//! client opens (see `control` and `stream`), and a place for the quinn tasks of them in a set of its own. It ends
//! when one of these happens: the client closes it, the connection has been silent for the idle time
//! (`idle_timeout_ms`, which quinn keeps), `conn_total` has passed since the accept (a response of a route with a
//! `stream` puts that off), a stream finds a fault of the connection (it is closed with the code of the fault), the
//! setup that the connection holds has been replaced because the configuration was read again, the stop has begun,
//! or the accept side calls to drain the connections (every connection that waits for a request is told: this one is
//! one if no request of it is open). When the proxy ends it, it sends `H3_NO_ERROR` and does not wait for the client.
//! The endpoint that is closed (the listener went from the configuration, or the stop) closes the connection the same
//! way, from quinn's side. A connection has a record of the type `connection` at its end, with a reason that is a fixed
//! text and the number of the requests that it read as far as their head.

use std::future::{Future, pending, poll_fn};
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use quinn::{Connecting, Connection, ConnectionError, VarInt};
use rustls::crypto::aws_lc_rs::default_provider;
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout_at};

use super::accept::Failure;
use super::control::{self, Taken};
use super::stream::{self, Cut, Life, Link, Open};
use super::wire::code::H3_NO_ERROR;
use super::wire::frame::{Credit, control_start};
use crate::config::{Http3Config, ListenerKind, ProxyConfig};
use crate::inbound::answer::Reply;
use crate::inbound::conn::{Ctx, Scheme, Shared};
use crate::inbound::head::Limits;
use crate::inbound::session::{Proto, Session, Summary, finish, first_head_by};
use crate::inbound::transport::io::Gauge;
use crate::inbound::transport::tls::{Hosts, Unshaken};

/// How a connection ended.
enum Ended {
    /// The proxy is done with it: the setup is replaced, the stop has begun, or the connections are to be drained.
    Proxy,
    /// The time of the connection (`conn_total`) has passed.
    Limit,
    /// A stream found a fault of the connection, which is closed with this code.
    Fault(u32),
    /// A response was not taken in by the client in time.
    Stalled,
    /// quinn says it is over.
    Closed(ConnectionError),
}

/// Serves the connection that `connecting` is the handshake of, which the listener at `listener` took from `peer`, to
/// its end. `unvalidated` is the permit of the handshakes of senders that are not verified, if the sender was one.
pub async fn serve(
    connecting: Connecting,
    peer: SocketAddr,
    ctx: Arc<Ctx>,
    listener: usize,
    unvalidated: Option<OwnedSemaphorePermit>,
) {
    let accept = Instant::now();
    let Some(handshake) = ctx.setup.tls.handshake(listener) else {
        finish(
            &ctx,
            Summary::unserved("no tls for the listener"),
            accept,
            peer,
            listener,
        );
        return;
    };
    let shaken = timeout_at(
        first_head_by(&ctx.setup.cfg, accept),
        handshake.accept_quic(connecting),
    )
    .await;
    drop(unvalidated);
    let summary = match shaken {
        Ok(Ok((connection, hosts))) => hold(connection, hosts, &ctx, accept, peer, listener).await,
        // The endpoint was closed under the handshake: the listener left the file, or the proxy stops. That is not a
        // failure of the client's handshake, so it is not counted as one.
        Ok(Err(Unshaken::Closed)) => Summary::unserved("quic closed by the proxy"),
        Ok(Err(Unshaken::Failed)) => {
            ctx.shared.counters.quic_failures.add();
            Summary::unserved("quic handshake failed")
        }
        Err(_) => {
            ctx.shared.counters.quic_failures.add();
            Summary::unserved("quic handshake not finished in time")
        }
    };
    finish(&ctx, summary, accept, peer, listener);
}

/// An attempt that failed in the step that accepts it (see `accept`): counted, and recorded when the sender was
/// verified. The state of a connection is made only for the record.
pub fn failed(failure: &Failure, shared: &Arc<Shared>) {
    shared.counters.quic_failures.add();
    if failure.verified {
        let ctx = Ctx {
            shared: shared.clone(),
            setup: shared.setup.current(),
        };
        let summary = Summary::unserved("quic handshake failed");
        finish(
            &ctx,
            summary,
            Instant::now(),
            failure.peer,
            failure.listener,
        );
    }
}

/// Holds `connection` until it ends (see the module documentation). `hosts` are those of the certificate of the
/// handshake, which the `Host` of each request is checked against.
async fn hold(
    connection: Connection,
    hosts: Arc<Hosts>,
    ctx: &Arc<Ctx>,
    accept: Instant,
    peer: SocketAddr,
    listener: usize,
) -> Summary {
    let cfg = &ctx.setup.cfg;
    let Some((address, http3)) = http3_of(cfg, listener) else {
        return Summary::unserved("no tls for the listener");
    };
    let local = SocketAddr::new(
        connection.local_ip().unwrap_or(address.ip()),
        address.port(),
    );
    let session = Session::new(
        ctx,
        peer,
        local,
        listener,
        Proto::H3,
        accept,
        Scheme::Https(hosts),
        Gauge::unbounded(),
    );
    let link = Arc::new(Link {
        session: session.clone(),
        life: Life::default(),
        credit: Arc::new(Credit::new()),
        taken: Taken::default(),
        limits: Limits {
            max_head_bytes: cfg.max_head_bytes,
            max_body: u64::try_from(cfg.max_body).unwrap_or(u64::MAX),
        },
        max_header_list: usize::try_from(http3.max_header_list).unwrap_or(usize::MAX),
    });
    // The streams that the connection has: the control stream of the proxy, and a stream for each request and for each
    // stream that the client opens for its control and for QPACK.
    let mut tasks: JoinSet<Option<Cut>> = JoinSet::new();
    let start = control_start(link.max_header_list, reserved_setting());
    let own = connection.clone();
    tasks.spawn(async move { control::open(own, start).await.map(Cut::Fault) });
    let mut stop = ctx.shared.ingress.watch();
    let mut replaced = ctx.setup.watch();
    let mut calls = ctx.shared.ingress.drained();
    // A stop that began before the watch was made is not seen by `changed`, nor is a replacement of the setup.
    let down = ctx.shared.ingress.is_closed() || ctx.setup.is_retired();
    let mut changed = pin!(stop.changed());
    let mut retired = pin!(replaced.changed());
    // A call to drain the connections counts only if none of the requests of this one is open.
    let idle = link.clone();
    let mut drained = pin!(async move {
        loop {
            if calls.changed().await.is_err() {
                pending::<()>().await;
            } else if idle.life.idle() {
                return;
            }
        }
    });
    let mut by = session.conn_by();
    let mut limit = pin!(sleep_until(by));
    let mut closed = pin!(connection.closed());
    let mut bi = pin!(connection.accept_bi());
    let mut uni = pin!(connection.accept_uni());
    let (mut taking_bi, mut taking_uni) = (true, true);
    let ended = poll_fn(|cx| {
        if down
            || changed.as_mut().poll(cx).is_ready()
            || retired.as_mut().poll(cx).is_ready()
            || drained.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Ended::Proxy);
        }
        // The address that the client has now is the one of the requests that begin from now on.
        while taking_bi && let Poll::Ready(taken) = bi.as_mut().poll(cx) {
            match taken {
                Ok((send, recv)) => {
                    let open = Open {
                        send,
                        recv,
                        remote: connection.remote_address(),
                    };
                    tasks.spawn(stream::serve(link.clone(), open));
                    bi.set(connection.accept_bi());
                }
                Err(_) => taking_bi = false,
            }
        }
        while taking_uni && let Poll::Ready(taken) = uni.as_mut().poll(cx) {
            match taken {
                Ok(recv) => {
                    let link = link.clone();
                    tasks.spawn(async move { control::serve(link, recv).await.map(Cut::Fault) });
                    uni.set(connection.accept_uni());
                }
                Err(_) => taking_uni = false,
            }
        }
        while let Poll::Ready(Some(done)) = tasks.poll_join_next(cx) {
            match done {
                Ok(Some(Cut::Fault(code))) => return Poll::Ready(Ended::Fault(code)),
                Ok(Some(Cut::Stalled)) => return Poll::Ready(Ended::Stalled),
                Ok(None) => {}
                Err(e) if e.is_panic() => ctx
                    .shared
                    .log
                    .line(&format!("conn {}: h3 stream panicked", session.id)),
                Err(_) => {}
            }
        }
        // A response that may take long puts the end of the connection off.
        let now_by = session.conn_by();
        if now_by != by {
            limit.as_mut().reset(now_by);
            by = now_by;
        }
        if limit.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ended::Limit);
        }
        closed.as_mut().poll(cx).map(Ended::Closed)
    })
    .await;
    match &ended {
        Ended::Proxy | Ended::Limit | Ended::Stalled => {
            connection.close(VarInt::from_u32(H3_NO_ERROR), b"");
        }
        Ended::Fault(code) => connection.close(VarInt::from_u32(*code), b""),
        Ended::Closed(_) => {}
    }
    let reason = match ended {
        Ended::Proxy => "quic closed by the proxy",
        Ended::Limit => "connection time limit",
        Ended::Fault(_) => "h3 protocol error",
        Ended::Stalled => "closed while the response was sent",
        Ended::Closed(
            ConnectionError::ConnectionClosed(_) | ConnectionError::ApplicationClosed(_),
        ) => "quic closed by the client",
        Ended::Closed(ConnectionError::TimedOut) => "quic idle timeout",
        // The endpoint was closed under the connection.
        Ended::Closed(ConnectionError::LocallyClosed) => "quic closed by the proxy",
        Ended::Closed(
            ConnectionError::VersionMismatch
            | ConnectionError::TransportError(_)
            | ConnectionError::Reset
            | ConnectionError::CidsExhausted,
        ) => "quic connection error",
    };
    let line = Reply {
        reason,
        ..Reply::NONE
    };
    session.summary(Some(line)).counted(link.life.served())
}

/// The address and the settings of `http3` of the listener at `listener`.
fn http3_of(cfg: &ProxyConfig, listener: usize) -> Option<(SocketAddr, Http3Config)> {
    let listener = cfg.listeners.get(listener)?;
    match &listener.kind {
        ListenerKind::Tls(tls) => tls.http3.map(|http3| (listener.address, http3)),
        _ => None,
    }
}

/// The number that picks the setting that is sent to be ignored (RFC 9114, section 7.2.4.1): any, so a random one
/// from the crypto provider, or 0 if it has none.
fn reserved_setting() -> u64 {
    let mut random = [0u8; 4];
    match default_provider().secure_random.fill(&mut random) {
        Ok(()) => u64::from(u32::from_be_bytes(random)),
        Err(_) => 0,
    }
}
