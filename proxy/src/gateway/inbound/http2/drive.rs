//! An HTTP/2 connection, from the preface to the close.
//!
//! hyper serves the connection with `request` as its service, and every stream is a task of its own on the runtime
//! (`TokioExecutor`), so a stream that panics or is aborted is reset and the connection and the other streams go
//! on; a panic has one line in the record. The bytes come to hyper through the `Watch` of `frames`, which gives the
//! preface and the header blocks their times. The settings of hyper are all written out in `drive`, none is left to
//! its defaults, which it does not promise to keep; the only limit that stays with h2 is the number of `CONTINUATION`
//! frames of a header block, which h2 derives from the size of the header list (5 at least).
//!
//! Every stream is made into the head of an HTTP/1.1 request (see `head`) and then goes the way of every request
//! (see `conn`), and is answered as one: its answer has a record of the type `request`, also when the head of the
//! stream could not be made (that record has no method, `Host` or path). A stream that hyper or h2 refuses before it
//! reaches the service (a reset, a head over the size, a stream over `max_streams`, a client that floods the
//! connection with resets) has no record of its own. The connection has one of the type `connection` at its end, with
//! a fixed reason and the number of streams that reached the service. A stream is counted when the service is
//! called, before anything is waited for.
//!
//! A WebSocket that the client opens with an extended CONNECT (see `head`) is a stream that hyper ends with the 200
//! that answers it: it drops the body of the response unread, and the tunnel goes on over the `Upgraded` that it gives
//! (the proxy tells it in `SETTINGS_ENABLE_CONNECT_PROTOCOL`, always: a route that does not let a WebSocket through
//! answers the CONNECT with 400, see `conn`, and a `:protocol` other than `websocket` with 501, see
//! `head::fields`). The tunnel runs as a task of its own, which the connection holds (it
//! ends with the connection, or when the tunnel is over), and takes a second `Guard` of the stream, so that the stream
//! counts as open for as long as the tunnel lives: without it the connection would be taken for idle, and wound down
//! and dropped with the tunnel in it. The 200 puts the time of the connection off as the response of a route with a
//! `stream` does, but a tunnel does not wind the connection down: a browser puts other requests on the connection.
//! An answer to the CONNECT that is not a 101 of the upstream (a 401 or a 403, say) is an ordinary short answer, and
//! does not wind the connection down either. A 2xx that is not the 200 of a tunnel (the answer of a rule that blocks
//! with a 2xx status is one) is not given to the client, for hyper would make a tunnel of it: the stream is reset.
//! A tunnel ends when the connection does, whatever the reason: the connection drops its tasks, which are aborted.
//!
//! A connection is wound down by one `graceful_shutdown` of hyper, which tells the client with a `GOAWAY` that no
//! new stream is taken, and ends the connection when the streams that are open are done. That is done when one of
//! these happens: the connection has served `keepalive_requests` streams or has lived `keepalive_time`, counted
//! when a stream begins (the streams that the client sent in the same write are taken, so the number is a measure
//! and the hard limit is `max_streams`); `keepalive_timeout` is 0 (after the first stream begins); the response of
//! a route with a `stream` is ready, which is then the last one (not the 200 of a tunnel, nor the answer to an
//! extended CONNECT); the stop has begun; the setup that the connection
//! holds has been replaced because the configuration was read again (the streams that are open finish, and none is
//! turned away before the client has been told); the accept side calls to drain
//! the connections and none of its streams is open; or no stream is open and none has begun in the time that a
//! connection waits for the first one (the same time as the first head of a plain connection) or, after the last
//! stream ended, for `keepalive_timeout`.
//!
//! Winding down does not always end the connection: hyper waits for the client to answer a `PING` that it sends
//! with the `GOAWAY`, and for ever if it does not, and until it is answered h2 takes new streams. So a client that
//! was told `lingering_timeout` ago is not waited for any more. A stream that begins after that is turned away: it is
//! reset, is not counted, is not inspected and has no record of its own, and when more than `max_streams` of them have
//! been turned away the connection is dropped at once. Otherwise it is dropped when no stream has been open for
//! `lingering_timeout`, counted from the end of the last stream or from the `GOAWAY`, whichever is later: a client
//! that answers the `PING` has that time to take the end of a response that began earlier. Only the streams that began
//! before the client had its time can end later and put the drop off, and they keep their own limits. The time of the
//! connection (`conn_total`) ends it in any case, and a response of a route with a `stream`, and the 200 of a tunnel,
//! put that time off as it does for HTTP/1.1.
//!
//! A client may also take no more of a response: h2 holds the next chunk back while the window of the client has no
//! room for it, and does not ask the body for another one, so no write is pending and nothing in `io` times it. So
//! a chunk that a body has handed on has an instant by which it has to be taken in: hyper asks the body for the next
//! frame as soon as h2 has taken the chunk in, and that ends the wait. The time is `response_idle`, or `idle_ms` of
//! the route if it has a `stream`: what a response that stands still has on HTTP/1.1. When it has passed for a chunk,
//! the connection is ended. Progress is counted per chunk that the body hands to the client side, not per byte, so a
//! client has to take each chunk within that time. A body that waits for the upstream is not counted: the client does
//! not hold it back, and the read of the upstream fails that stream alone when it is silent for too long.
//!
//! The close is done here: the writing direction is ended (on TLS that sends the closing alert first) and the
//! connection lingers, reads and discards what the client still sends for a while (see `session`), so that a
//! `GOAWAY` that hyper has sent is not taken away by a reset. It does not linger when the connection was cut at
//! its time, when the preface or a header block did not come in time, when it was dropped for not answering, or when
//! a response stood still.

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::panic::{self, AssertUnwindSafe};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use http::request::Parts;
use http::{Method, Request, Response};
use http_body::Body;
use hyper::body::Incoming;
use hyper::server::conn::http2::Builder;
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout_at};

use super::frames::Watch;
use crate::config::{Http2Config, ProxyConfig};
use crate::forward::tunnel::Tunnel;
use crate::inbound::answer::{Abort, Noted, Reply, answer};
use crate::inbound::conn::{ClientBody, Ctx, Handled, Scheme, Unanswered, after, peer_gone};
use crate::inbound::head::fields::{build, upstream_uri};
use crate::inbound::head::{Limits, Reject, Source};
use crate::inbound::session::{
    Progress, Proto, Session, Summary, Tracked, close_write, first_head_by, linger, lock,
};
use crate::inbound::transport::tls::Hosts;
use crate::log::Log;

/// The streams that a client may reset before they are accepted, and the streams that the proxy may reset because
/// of what the client sent, before the connection is ended with a `GOAWAY`.
const PENDING_RESETS: usize = 20;
const LOCAL_ERROR_RESETS: usize = 1024;
/// The size of a frame (the least that HTTP/2 allows), and of the table of HPACK, in bytes.
const FRAME_SIZE: u32 = 16384;
const HEADER_TABLE: u32 = 4096;

/// What the connection and its streams share.
struct Life {
    /// Streams that reached the service.
    served: AtomicU64,
    /// Streams that are open: the service has been called and the response is not complete, or a tunnel that the
    /// stream opened is going on (it has a guard of its own).
    active: AtomicU64,
    /// When the last stream ended (the accept, before there was one).
    last_end: Mutex<Instant>,
    /// No more streams are taken: the connection is to be wound down.
    wind_down: AtomicBool,
    /// When the client was told that no more streams are taken (the `GOAWAY` goes out then).
    told: OnceLock<Instant>,
    /// Streams that began too late and were turned away.
    refused: AtomicU64,
    /// The streams whose body has handed a chunk on that h2 has not taken in yet, by their numbers, with the instant
    /// by which it has to.
    held: Mutex<BTreeMap<u64, Instant>>,
    /// The task of the connection, woken when something here changes.
    parked: Mutex<Option<Waker>>,
}

/// A stream that is open. It is dropped with the response, or with the service if that ends without one. A tunnel has
/// another for the stream (see `again`).
struct Guard {
    life: Arc<Life>,
    /// The place of the stream among those that reached the service.
    n: u64,
    /// How long a chunk of the response may wait for the client.
    limit: Duration,
}

impl Life {
    fn new(accept: Instant) -> Arc<Life> {
        Arc::new(Life {
            served: AtomicU64::new(0),
            active: AtomicU64::new(0),
            last_end: Mutex::new(accept),
            wind_down: AtomicBool::new(false),
            told: OnceLock::new(),
            refused: AtomicU64::new(0),
            held: Mutex::new(BTreeMap::new()),
            parked: Mutex::new(None),
        })
    }

    /// A stream begins: it is counted, and the connection is wound down if it has served enough. A client that
    /// was told `lingering_timeout` ago has had its time: its stream is not counted as served but as turned away,
    /// and there is no guard for it.
    fn enter(self: &Arc<Self>, cfg: &ProxyConfig, accept: Instant) -> Option<Guard> {
        if let Some(told) = self.told.get()
            && Instant::now() >= after(*told, cfg.lingering_timeout)
        {
            self.refused.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let n = self
            .served
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        self.active.fetch_add(1, Ordering::AcqRel);
        if n >= u64::try_from(cfg.keepalive_requests).unwrap_or(u64::MAX)
            || accept.elapsed() >= cfg.keepalive_time
            || cfg.keepalive_timeout.is_zero()
        {
            self.wind_down();
        }
        Some(Guard {
            life: self.clone(),
            n,
            limit: cfg.response_idle,
        })
    }

    fn wind_down(&self) {
        self.wind_down.store(true, Ordering::Release);
        self.wake();
    }

    fn idle(&self) -> bool {
        self.active.load(Ordering::Acquire) == 0
    }

    /// The earliest instant by which a chunk that waits for the client has to be taken in, if one waits.
    fn held_by(&self) -> Option<Instant> {
        lock(&self.held).values().min().copied()
    }

    fn park(&self, waker: &Waker) {
        *lock(&self.parked) = Some(waker.clone());
    }

    fn wake(&self) {
        let waker = lock(&self.parked).take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl Guard {
    /// A second guard for the same stream, for a tunnel: hyper drops the first one with the response, which it ends the
    /// stream with, and the stream is open for as long as the tunnel goes on. It is not a stream that reached the
    /// service once more, so it is not counted in `served`.
    fn again(&self) -> Guard {
        self.life.active.fetch_add(1, Ordering::AcqRel);
        Guard {
            life: self.life.clone(),
            n: self.n,
            limit: self.limit,
        }
    }
}

/// What the service of a stream hands to the connection when the 200 that opens a tunnel is ready: the way to the
/// client's side of the tunnel, the tunnel, and the guard that keeps the stream open.
struct Opened {
    on: OnUpgrade,
    tunnel: Tunnel,
    guard: Guard,
}

impl Opened {
    /// The task of the tunnel: waits for the client's side, which hyper gives once the 200 has been sent, and runs the
    /// tunnel over it. The guard is held until the tunnel is over. A client's side that does not come gives the tunnel
    /// up.
    async fn run(self, ctx: Arc<Ctx>) {
        let Opened { on, tunnel, guard } = self;
        let _guard = guard;
        match on.await {
            Ok(upgraded) => {
                tunnel
                    .run(&mut TokioIo::new(upgraded), Bytes::new(), &ctx.setup.cfg)
                    .await;
            }
            Err(_) => tunnel.failed(),
        }
    }
}

impl Progress for Guard {
    fn taken(&mut self) {
        lock(&self.life.held).remove(&self.n);
    }

    fn held(&mut self) {
        let by = after(Instant::now(), self.limit);
        let earliest = {
            let mut held = lock(&self.life.held);
            held.insert(self.n, by);
            held.values().min() == Some(&by)
        };
        // The connection waits for the earliest instant. A later one is found when that one has come, so only an
        // instant that is not later than what it waits for has to wake it.
        if earliest {
            self.life.wake();
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        lock(&self.life.held).remove(&self.n);
        // The time comes first, so that a connection that sees no stream open sees when the last one ended.
        *lock(&self.life.last_end) = Instant::now();
        self.life.active.fetch_sub(1, Ordering::AcqRel);
        self.life.wake();
    }
}

/// How the work of the connection ended.
enum Ended {
    Conn(hyper::Result<()>),
    /// The time of the connection passed.
    Limit,
    /// The client was told `lingering_timeout` ago and the connection did not end: no stream has been open since
    /// then or since the last one ended, or the client goes on opening streams that are turned away.
    Dropped,
    /// A chunk of a response waited for the client for as long as it may.
    Stalled,
}

/// Serves the connection of the listener at `listener` to its end. `hosts` are those of the certificate of the
/// handshake.
// One argument for each part of the connection that it is made of; a struct of them would only repeat their names.
#[allow(clippy::too_many_arguments)]
pub(in crate::gateway::inbound) async fn run<T>(
    stream: T,
    peer: SocketAddr,
    local: SocketAddr,
    ctx: &Arc<Ctx>,
    listener: usize,
    accept: Instant,
    hosts: Arc<Hosts>,
    settings: Http2Config,
) -> Summary
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let cfg = &ctx.setup.cfg;
    let head_by = first_head_by(cfg, accept);
    let (mut watch, gauge) = Watch::new(
        stream,
        head_by,
        cfg.head_read,
        cfg.conn_total,
        cfg.response_idle,
    );
    let session = Session::new(
        ctx,
        peer,
        local,
        listener,
        Proto::H2,
        accept,
        Scheme::Https(hosts),
        gauge,
    );
    let life = Life::new(accept);
    let ended = drive(&session, &life, &settings, &mut watch, head_by).await;
    let (reason, lingers) = if watch.timed_out() {
        (Reject::Timeout.reason(), false)
    } else {
        match &ended {
            Ended::Conn(Ok(())) => ("h2 connection ended", true),
            Ended::Conn(Err(e)) if peer_gone(e) => ("connection error", true),
            Ended::Conn(Err(_)) => ("h2 protocol error", true),
            Ended::Limit => ("connection time limit", false),
            Ended::Dropped => ("h2 goaway not answered", false),
            Ended::Stalled => ("closed while the response was sent", false),
        }
    };
    if !matches!(ended, Ended::Limit) {
        let by = after(Instant::now(), cfg.response_idle).min(session.conn_by());
        let sock = watch.stream();
        let _ = timeout_at(by, close_write(sock)).await;
        if lingers {
            linger(sock, cfg, session.conn_by()).await;
        }
    }
    let line = Reply {
        reason,
        ..Reply::NONE
    };
    session
        .summary(Some(line))
        .counted(life.served.load(Ordering::Relaxed))
}

/// Lets hyper serve the connection, winds it down when it is time (see the module documentation), and drops it when
/// it does not end.
async fn drive<T>(
    session: &Arc<Session>,
    life: &Arc<Life>,
    settings: &Http2Config,
    watch: &mut Watch<T>,
    head_by: Instant,
) -> Ended
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let ctx = &session.ctx;
    let cfg = &ctx.setup.cfg;
    // The tunnels of the streams: the service sends each to the connection, which runs it in a task of its own. The set
    // is here and not in `life`, which a tunnel's guard holds: a set that holds the task that holds the set would never
    // be dropped, and a tunnel could outlive its connection. A stream sends one tunnel, once, and a tunnel that runs is
    // a stream that is open still, so at most `max_streams` are on their way or running: the channel has room for that
    // many, and the connection takes what is in it at each turn.
    let room = usize::try_from(settings.max_streams).unwrap_or(1).max(1);
    let (open, mut arrivals) = mpsc::channel(room);
    let mut tunnels = JoinSet::new();
    let service = {
        let (session, life) = (session.clone(), life.clone());
        let limits = Limits {
            max_head_bytes: cfg.max_head_bytes,
            max_body: u64::try_from(cfg.max_body).unwrap_or(u64::MAX),
        };
        service_fn(move |req: Request<Incoming>| {
            // A stream that begins too late has no guard, and `request` turns it away.
            let guard = life.enter(&session.ctx.setup.cfg, session.accept);
            Watched {
                inner: Box::pin(request(session.clone(), limits, req, guard, open.clone())),
                log: session.ctx.shared.log.clone(),
                id: session.id,
            }
        })
    };
    let mut server = Builder::new(TokioExecutor::new());
    server
        .timer(TokioTimer::new())
        .max_concurrent_streams(settings.max_streams)
        .initial_stream_window_size(settings.stream_window)
        .initial_connection_window_size(settings.connection_window)
        .adaptive_window(false)
        .max_header_list_size(settings.max_header_list)
        .max_send_buf_size(settings.send_buffer)
        .max_frame_size(FRAME_SIZE)
        .header_table_size(HEADER_TABLE)
        .auto_date_header(true)
        .max_pending_accept_reset_streams(PENDING_RESETS)
        .max_local_error_reset_streams(LOCAL_ERROR_RESETS)
        .enable_connect_protocol();
    let mut stop = ctx.shared.ingress.watch();
    let mut changed = pin!(stop.changed());
    let mut replaced = ctx.setup.watch();
    let mut retired = pin!(replaced.changed());
    // A call to drain the connections: it counts only if none of the streams of this one is open.
    let mut calls = ctx.shared.ingress.drained();
    let idle = life.clone();
    let mut drained = pin!(async move {
        loop {
            if calls.changed().await.is_err() {
                std::future::pending::<()>().await;
            } else if idle.idle() {
                return;
            }
        }
    });
    let mut conn = pin!(server.serve_connection(TokioIo::new(&mut *watch), service));
    // The connection is wound down once, and `life.told` has the instant. A stop that began before this is not seen
    // by `changed`, nor is a replacement of the setup by `retired`.
    let mut down = ctx.shared.ingress.is_closed() || ctx.setup.is_retired();
    let mut by = session.conn_by();
    let mut limit = pin!(sleep_until(by));
    let mut wait = pin!(sleep_until(by));
    let mut waiting: Option<Instant> = None;
    let mut stall = pin!(sleep_until(by));
    let mut stalling: Option<Instant> = None;
    poll_fn(|cx| {
        life.park(cx.waker());
        loop {
            // The tunnels that streams have opened begin, and those that are over go. A tunnel does not end the
            // connection, but its guard wakes this task when it ends, and the wait below goes by the streams that are
            // open.
            while let Poll::Ready(Some(opened)) = arrivals.poll_recv(cx) {
                tunnels.spawn(opened.run(ctx.clone()));
            }
            while let Poll::Ready(Some(done)) = tunnels.poll_join_next(cx) {
                if let Err(e) = done
                    && e.is_panic()
                {
                    ctx.shared
                        .log
                        .line(&format!("conn {}: h2 tunnel panicked", session.id));
                }
            }
            if life.told.get().is_none()
                && (down
                    || changed.as_mut().poll(cx).is_ready()
                    || retired.as_mut().poll(cx).is_ready()
                    || drained.as_mut().poll(cx).is_ready()
                    || life.wind_down.load(Ordering::Acquire))
            {
                down = true;
                let _ = life.told.set(Instant::now());
                conn.as_mut().graceful_shutdown();
            }
            if let Poll::Ready(done) = conn.as_mut().poll(cx) {
                return Poll::Ready(Ended::Conn(done));
            }
            // The service is called inside that poll, which is where the streams that begin too late are turned
            // away: a client that goes on sending them is not answered any more.
            if life.refused.load(Ordering::Relaxed) > u64::from(settings.max_streams) {
                return Poll::Ready(Ended::Dropped);
            }
            // The service may have put off the end of the connection while it was polled.
            let now_by = session.conn_by();
            if now_by != by {
                limit.as_mut().reset(now_by);
                by = now_by;
            }
            if limit.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Ended::Limit);
            }
            // A chunk that waits for the client. This task is not woken when a chunk is taken in, so the instant that
            // was waited for can be too early: it is taken again.
            match life.held_by() {
                Some(at) => {
                    if stalling != Some(at) {
                        stall.as_mut().reset(at);
                        stalling = Some(at);
                    }
                    if stall.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Ended::Stalled);
                    }
                }
                None => stalling = None,
            }
            // While no stream is open there is a time to wait for one, or for the client to end the connection that
            // was wound down: the client is not waited for longer than `lingering_timeout` from the `GOAWAY` or from
            // the end of the last stream, whichever is later.
            let ended = *lock(&life.last_end);
            let at = life.idle().then(|| match life.told.get() {
                Some(told) => after(ended.max(*told), cfg.lingering_timeout),
                None if life.served.load(Ordering::Relaxed) == 0 => head_by,
                None => after(ended, cfg.keepalive_timeout),
            });
            let Some(at) = at else {
                waiting = None;
                return Poll::Pending;
            };
            if waiting != Some(at) {
                wait.as_mut().reset(at);
                waiting = Some(at);
            }
            if wait.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            if life.told.get().is_some() {
                return Poll::Ready(Ended::Dropped);
            }
            // The wait is over, and the connection is wound down.
            down = true;
        }
    })
    .await
}

/// The service: one stream, from its head to its response. `open` is the way to the connection for the tunnel that the
/// stream may open.
async fn request(
    session: Arc<Session>,
    limits: Limits,
    req: Request<Incoming>,
    guard: Option<Guard>,
    open: mpsc::Sender<Opened>,
) -> Result<Response<Tracked<Guard>>, Abort> {
    // A stream that began too late is reset, with no record.
    let mut guard = guard.ok_or(Abort)?;
    let start = Instant::now();
    let no_body = req.body().is_end_stream();
    let (mut parts, body) = req.into_parts();
    let mut on = None;
    let head = build(&parts, no_body, &limits, Source::Http2).and_then(|head| {
        parts.uri = upstream_uri(&head)?;
        on = take_connect(&mut parts)?;
        Ok(head)
    });
    let head = match head {
        Ok(head) => head,
        Err(reject) => {
            let reply = Reply::of(reject);
            let noted = Noted::new(session.ctx.shared.ids.mint(), reply, session.peer.ip());
            return Ok(session.track(noted, answer(reply.status), start, guard));
        }
    };
    let conn = session.conn(head, session.peer, start);
    let _unanswered = Unanswered::new(&conn, &session, start);
    let Handled {
        noted,
        response,
        tunnel,
        stream,
    } = conn
        .handle(parts, ClientBody::hyper(body, session.gauge.clone()))
        .await;
    match response {
        Ok(response) => {
            // The response may take long, so it is the last one, as on an HTTP/1.1 connection.
            if let Some(stream) = &stream {
                session.lengthen(stream);
                guard.life.wind_down();
                guard.limit = stream.idle;
            }
            // hyper makes a tunnel of any 2xx answer to a CONNECT, so a 2xx goes to the client only as the 200 of a
            // tunnel that the connection runs (see `origin`), with its times from the 200 on and no wind down of the
            // connection. Any other 2xx gets here with no tunnel (the answer of a rule that blocks with a 2xx status
            // is one), and so does a 200 that the connection cannot take the tunnel of (it is over: the channel has
            // room for every stream). Neither is given: the stream is reset, and the record of the request, which says
            // what it came to, is the only one.
            let given = match (on, tunnel) {
                (Some(on), Some(tunnel)) => {
                    session.lengthen(tunnel.stream());
                    let guard = guard.again();
                    match open.try_send(Opened { on, tunnel, guard }) {
                        Ok(()) => true,
                        Err(TrySendError::Full(opened) | TrySendError::Closed(opened)) => {
                            opened.tunnel.failed();
                            false
                        }
                    }
                }
                (Some(_), None) => !response.status().is_success(),
                _ => true,
            };
            if !given {
                let mut noted = noted;
                session.note(&mut noted, start, 0);
                return Err(Abort);
            }
            Ok(session.track(noted, response, start, guard))
        }
        Err(abort) => {
            let mut noted = noted;
            session.note(&mut noted, start, 0);
            Err(abort)
        }
    }
}

/// The handle on the client's side of the tunnel of an extended CONNECT, if the stream is one (its method is still
/// CONNECT, for `build` has written the head of a `GET` of it and no other CONNECT passes the head). The method of
/// `parts` becomes the `GET` that the upstream is sent. A CONNECT of hyper always has the handle.
fn take_connect(parts: &mut Parts) -> Result<Option<OnUpgrade>, Reject> {
    if parts.method != Method::CONNECT {
        return Ok(None);
    }
    parts.method = Method::GET;
    parts
        .extensions
        .remove::<OnUpgrade>()
        .map(Some)
        .ok_or(Reject::BadRequest)
}

/// A future whose panic has a line in the record before it goes on.
struct Watched<F> {
    inner: Pin<Box<F>>,
    log: Log,
    id: u64,
}

impl<F: Future> Future for Watched<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let this = self.get_mut();
        match panic::catch_unwind(AssertUnwindSafe(|| this.inner.as_mut().poll(cx))) {
            Ok(polled) => polled,
            Err(payload) => {
                this.log
                    .line(&format!("conn {}: h2 stream panicked", this.id));
                panic::resume_unwind(payload)
            }
        }
    }
}

#[cfg(test)]
mod tests;
