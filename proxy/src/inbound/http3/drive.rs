//! A QUIC connection, from the handshake to the close.
//!
//! The handshake has the time that the first head has on TCP (`first_head_by`), counted from the accept; one that
//! fails or is not done in time ends the connection with one record and counts a failure of a QUIC handshake. The
//! endpoint is not closed under it (see `accept`): a handshake goes on while the listener leaves the file or the
//! proxy stops, with the setup that it began with. The permit of the handshakes of senders that are not verified (see
//! `accept`) is held until the handshake has ended, whatever it came to, and a client that has ended one is taken to
//! be verified (RFC 9000, 8.1).
//!
//! After the handshake the connection is held. It has a `Session` like a connection of TCP (the address that the client
//! has when a stream begins is the one of that request), a control stream of the proxy, a task for each stream that the
//! client opens (see `control` and `stream`), and a place for the quinn tasks of them in a set of its own. It ends
//! when one of these happens: the client closes it, the connection has been silent for the idle time
//! (`idle_timeout_ms`, which quinn keeps), `conn_total` has passed since the accept (a response of a route with a
//! `stream` puts that off), a stream finds a fault of the connection (it is closed with the code of the fault), or the
//! proxy winds it down.
//!
//! The proxy winds a connection down when the setup that it holds has been replaced because the configuration was read
//! again, when the stop has begun, when the accept side calls to drain the connections (every connection that waits
//! for a request is told: this one is one if no request of it is open), when it has taken `keepalive_requests`
//! requests or has lived `keepalive_time` (the requests that were taken together with the last are served), when
//! `keepalive_timeout` is 0 and a request is taken, when a response of a route with a `stream` begins, and when it is
//! idle: with no request that was read as far as its head, for as long as the first head has on TCP
//! (`first_head_by`), and after that for `keepalive_timeout` from the end of the last request. A request is open from
//! the moment its stream is taken until the client has taken its response in (see `stream`). A connection with no
//! request open is closed at once, with `H3_NO_ERROR` and no GOAWAY. One that has some is sent a GOAWAY frame, once
//! (see `control`), with the id of the first request stream that it will not serve (RFC 9114, section 5.2): the
//! streams that the client opens from then on are turned away, unread, with `H3_REQUEST_REJECTED` (see `Turning`), and
//! the client is given no room for more of them. The requests that are open are served to their end, and then the
//! connection is closed with `H3_NO_ERROR`. The stop bounds the wait by `stop_wait`. A connection whose endpoint is
//! dropped (when the connections of a listener that left are over, or when the stop has waited for them) is closed from
//! quinn's side. A connection has a record of the type `connection` at its end, with a reason that is a fixed text and
//! the number of the requests that it read as far as their head.

use std::future::{Future, pending, poll_fn};
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use quinn::{Connecting, Connection, ConnectionError, RecvStream, SendStream, VarInt};
use rustls::crypto::aws_lc_rs::default_provider;
use tokio::sync::{OwnedSemaphorePermit, oneshot, watch};
use tokio::task::{JoinSet, yield_now};
use tokio::time::{Instant, Sleep, sleep_until, timeout_at};

use super::accept::Failure;
use super::control::{self, Taken};
use super::stream::{self, Cut, Guard, Life, Link, Open};
use super::wire::code::{H3_NO_ERROR, H3_REQUEST_REJECTED};
use super::wire::frame::{Credit, control_start};
use crate::config::{Http3Config, ListenerKind, ProxyConfig};
use crate::inbound::answer::Reply;
use crate::inbound::conn::{Ctx, Scheme, Shared, after};
use crate::inbound::head::Limits;
use crate::inbound::session::{Proto, Session, Summary, finish, first_head_by};
use crate::inbound::transport::io::Gauge;
use crate::inbound::transport::tls::{Hosts, Unshaken};

/// The longest that the streams that come after the GOAWAY are held before they are turned away. The GOAWAY is given to
/// quinn by the control task and sent by the task of quinn's connection: two turns of the loop of the proxy, which take
/// no time unless the loop is busy. 20 ms is for a busy loop, and is short for the client, which waits for the answer
/// to a request that it can send again on another connection.
const TURN_AWAY_BY: Duration = Duration::from_millis(20);

/// The streams that the client opens after the GOAWAY, which are turned away with `H3_REQUEST_REJECTED`, unread. A
/// GOAWAY names the first request stream that the server will not process (RFC 9114, section 5.2), and a stream that is
/// turned away is one that comes after it: the client is to be told first. So they are not turned away before the GOAWAY
/// has been handed to quinn and a turn of the loop has gone by since, for quinn writes the resets of a flight before the
/// data of its streams, and a reset that is given to it first reaches the client before the GOAWAY. Until then the
/// streams are held as they are. There are no more of them than the room that the client had when the GOAWAY was
/// decided (it is given none after), and they are held for `TURN_AWAY_BY` at the most.
struct Turning {
    held: Vec<(SendStream, RecvStream)>,
    /// The control task sends when it has written the GOAWAY: none once that is seen.
    written: Option<oneshot::Receiver<()>>,
    /// The GOAWAY is written and the turn of the loop that follows is to come.
    seen: bool,
    open: bool,
    by: Pin<Box<Sleep>>,
}

impl Turning {
    fn new(written: oneshot::Receiver<()>) -> Turning {
        Turning {
            held: Vec::new(),
            written: Some(written),
            seen: false,
            open: false,
            by: Box::pin(sleep_until(Instant::now())),
        }
    }

    /// A stream that came after the GOAWAY was decided.
    fn take(&mut self, send: SendStream, recv: RecvStream) {
        if self.open {
            turn_away(send, recv);
            return;
        }
        if self.held.is_empty() {
            self.by.as_mut().reset(Instant::now() + TURN_AWAY_BY);
        }
        self.held.push((send, recv));
    }

    /// Turns the streams that are held away when it is time: after the turn that follows the writing of the GOAWAY, or
    /// at `TURN_AWAY_BY`.
    fn poll(&mut self, cx: &mut Context<'_>) {
        if self.open {
            return;
        }
        if self.seen {
            self.open = true;
        } else if let Some(written) = self.written.as_mut()
            && Pin::new(written).poll(cx).is_ready()
        {
            // The loop is given one turn, which the task of quinn's connection takes to send the GOAWAY.
            self.seen = true;
            self.written = None;
            cx.waker().wake_by_ref();
        }
        if !self.held.is_empty() && self.by.as_mut().poll(cx).is_ready() {
            self.open = true;
        }
        if self.open {
            self.finish();
        }
    }

    /// Turns away the streams that are held.
    fn finish(&mut self) {
        for (send, recv) in self.held.drain(..) {
            turn_away(send, recv);
        }
    }
}

/// Turns a stream away, unread: its response is reset and the client is told to stop sending.
fn turn_away(mut send: SendStream, mut recv: RecvStream) {
    let code = VarInt::from_u32(H3_REQUEST_REJECTED);
    let _ = send.reset(code);
    let _ = recv.stop(code);
}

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
        life: Life::new(accept),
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
    // The id for the GOAWAY frame, which the connection decides when it is wound down while a request is open.
    let (goaway, told) = watch::channel(None::<u64>);
    let (written, wrote) = oneshot::channel();
    tasks.spawn(async move {
        control::open(own, start, told, written)
            .await
            .map(Cut::Fault)
    });
    let mut turning = Turning::new(wrote);
    let mut stop = ctx.shared.ingress.watch();
    let mut replaced = ctx.setup.watch();
    let mut calls = ctx.shared.ingress.drained();
    // A stop that began before the watch was made is not seen by `changed`, nor is a replacement of the setup.
    let mut down = ctx.shared.ingress.is_closed() || ctx.setup.is_retired();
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
    let head_by = first_head_by(cfg, accept);
    let mut by = session.conn_by();
    let mut limit = pin!(sleep_until(by));
    let mut wait = pin!(sleep_until(by));
    let mut waiting: Option<Instant> = None;
    let mut closed = pin!(connection.closed());
    let mut bi = pin!(connection.accept_bi());
    let mut uni = pin!(connection.accept_uni());
    let (mut taking_bi, mut taking_uni) = (true, true);
    // The streams that were taken, the id of the last of them, and whether the connection is being wound down.
    let (mut count, mut last, mut winding) = (0u64, None::<u64>, false);
    let ended = poll_fn(|cx| {
        link.life.park(cx.waker());
        loop {
            // The address that the client has now is the one of the requests that begin from now on. A stream that
            // came together with the one that wound the connection down is served, one that comes after it is not.
            while taking_bi && let Poll::Ready(taken) = bi.as_mut().poll(cx) {
                match taken {
                    Ok((send, recv)) => {
                        count += 1;
                        last = Some(u64::from(send.id()));
                        if winding {
                            turning.take(send, recv);
                        } else {
                            let open = Open {
                                send,
                                recv,
                                remote: connection.remote_address(),
                                guard: Guard::enter(&link, count),
                            };
                            tasks.spawn(stream::serve(link.clone(), open));
                        }
                        bi.set(connection.accept_bi());
                    }
                    Err(_) => taking_bi = false,
                }
            }
            while taking_uni && let Poll::Ready(taken) = uni.as_mut().poll(cx) {
                match taken {
                    Ok(recv) => {
                        let link = link.clone();
                        tasks
                            .spawn(async move { control::serve(link, recv).await.map(Cut::Fault) });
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
            // The connection is wound down once. With no request open there is nobody to tell; with some, the
            // client is told which streams are not served, and the streams that it may still open are no more than
            // it has room for already. Nothing is waited for between the id and the streams that are turned away.
            if !winding
                && (down
                    || changed.as_mut().poll(cx).is_ready()
                    || retired.as_mut().poll(cx).is_ready()
                    || drained.as_mut().poll(cx).is_ready()
                    || link.life.winding_down())
            {
                winding = true;
                if !link.life.idle() {
                    goaway.send_replace(Some(last.map_or(0, |id| id.saturating_add(4))));
                    connection.set_max_concurrent_bi_streams(VarInt::from_u32(0));
                }
            }
            if winding {
                turning.poll(cx);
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
            if let Poll::Ready(error) = closed.as_mut().poll(cx) {
                return Poll::Ready(Ended::Closed(error));
            }
            // A request that is open has times of its own. With none open, a connection that is being wound down is
            // done, and another has a time to wait for a request: the first head, and then `keepalive_timeout` from the
            // end of the last request.
            if !link.life.idle() {
                waiting = None;
                return Poll::Pending;
            }
            if winding {
                return Poll::Ready(Ended::Proxy);
            }
            let at = if link.life.served() == 0 {
                head_by
            } else {
                after(link.life.last_end(), cfg.keepalive_timeout)
            };
            if waiting != Some(at) {
                wait.as_mut().reset(at);
                waiting = Some(at);
            }
            if wait.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            down = true;
        }
    })
    .await;
    // The streams that are held are turned away before the close. A GOAWAY that the control stream was given reaches
    // quinn when its task has run: the close does not wait for it.
    turning.finish();
    if goaway.borrow().is_some() {
        yield_now().await;
    }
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
