//! A QUIC connection, from the handshake to the close.
//!
//! The handshake has the time that the first head has on TCP (`first_head_by`), counted from the accept; one that
//! fails or is not done in time ends the connection with one record and counts a failure of a QUIC handshake. One that
//! the proxy ends by closing the endpoint under it (the listener left the file, or the stop) has a record that says it
//! was closed by the proxy, and is no failure. The permit of the handshakes of senders that are not verified (see
//! `accept`) is held until the handshake has ended, whatever it came to, and a client that has ended one is taken to
//! be verified (RFC 9000, 8.1).
//!
//! After the handshake the connection is held, and nothing is read from the streams that the client opens: they are
//! bounded by the windows of `http3`. It ends when one of these happens: the client closes it, the connection has been
//! silent for the idle time (`idle_timeout_ms`, which quinn keeps), `conn_total` has passed since the accept, the
//! setup that the connection holds has been replaced because the configuration was read again, the stop has begun, or
//! the accept side calls to drain the connections (every connection that waits for a request is told, and this one
//! waits for none). When the proxy ends it, it sends `H3_NO_ERROR` and does not wait for the client. The endpoint
//! that is closed (the listener went from the configuration, or the stop) closes the connection the same way, from
//! quinn's side. A connection has a record of the type `connection` at its end, with a reason that is a fixed text.

use std::future::{Future, pending, poll_fn};
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use quinn::{Connecting, Connection, ConnectionError, VarInt};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Instant, sleep_until, timeout_at};

use super::accept::{Failure, H3_NO_ERROR};
use crate::inbound::conn::{Ctx, Shared, after};
use crate::inbound::session::{Summary, finish, first_head_by};
use crate::inbound::transport::tls::{Hosts, Unshaken};

/// How a connection ended.
enum Ended {
    /// The proxy is done with it: the setup is replaced, the stop has begun, or the connections are to be drained.
    Proxy,
    /// The time of the connection (`conn_total`) has passed.
    Limit,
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
        Ok(Ok((connection, hosts))) => hold(connection, hosts, &ctx, accept).await,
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

/// Holds `connection` until it ends (see the module documentation). `_hosts` are those of the certificate of the
/// handshake. Nothing uses them yet, for the connection reads no request: when it does, the `Host` of each request
/// is checked against them. They are held for as long as the connection lives.
async fn hold(
    connection: Connection,
    _hosts: Arc<Hosts>,
    ctx: &Arc<Ctx>,
    accept: Instant,
) -> Summary {
    let mut stop = ctx.shared.ingress.watch();
    let mut replaced = ctx.setup.watch();
    let mut calls = ctx.shared.ingress.drained();
    // A stop that began before the watch was made is not seen by `changed`, nor is a replacement of the setup.
    let down = ctx.shared.ingress.is_closed() || ctx.setup.is_retired();
    let mut changed = pin!(stop.changed());
    let mut retired = pin!(replaced.changed());
    let mut drained = pin!(async {
        if calls.changed().await.is_err() {
            pending::<()>().await;
        }
    });
    let mut limit = pin!(sleep_until(after(accept, ctx.setup.cfg.conn_total)));
    let mut closed = pin!(connection.closed());
    let ended = poll_fn(|cx| {
        if down
            || changed.as_mut().poll(cx).is_ready()
            || retired.as_mut().poll(cx).is_ready()
            || drained.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Ended::Proxy);
        }
        if limit.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ended::Limit);
        }
        closed.as_mut().poll(cx).map(Ended::Closed)
    })
    .await;
    if matches!(ended, Ended::Proxy | Ended::Limit) {
        connection.close(VarInt::from_u32(H3_NO_ERROR), b"");
    }
    let reason = match ended {
        Ended::Proxy => "quic closed by the proxy",
        Ended::Limit => "connection time limit",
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
    Summary::unserved(reason)
}
