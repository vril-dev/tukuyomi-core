//! Forwarding an allowed request to a server of an upstream group, and checking its answer.
//!
//! The request leaves in the form that was inspected, with these changes only: the fields that belong to the
//! connection with the client are removed, the forwarding fields are added (and `Connection: close` when the
//! connections to the upstream are not kept), the edits of the route are made (see `rewrite`), and the body is the
//! inspected bytes, followed by the rest of the body, if it is longer, as the client sends it: with the framing the
//! client used (the length it announced, or chunked), and not held (see `upload`). The names that the client listed
//! in `Connection` are collected before anything is removed and
//! are removed with the other hop-by-hop fields. The fields that are added come after the removal, so a client
//! cannot take them away by naming them. The handshake of a WebSocket that the route lets through is the one request
//! that asks the upstream to switch protocols: it gets `Connection: upgrade` and `Upgrade: websocket` as fixed
//! values, which neither the client nor the route can change.
//!
//! A request of a route with `inspect_response` asks for a whole answer that is not coded (`Forward::identity`): its
//! `Accept-Encoding` is `identity` in place of the client's, and its `Range` and `If-Range` are left out, so that the
//! client cannot have a part of the body, or a body that is not read, in place of the answer. This is done before the
//! edits of the route are made, so that a route that sets or removes these fields itself has its way.
//!
//! The forwarding fields tell the upstream who the client is. A peer that is in `trusted_proxies` is believed: its
//! `X-Forwarded-For` lines are kept and its own address is added at the end, and its `X-Forwarded-Proto` is kept if
//! it is exactly `http` or `https`, and otherwise it is the scheme of the listener the request came in on; its other
//! claims (see `CLIENT_CLAIMS`) pass as they are. From any other peer all of those claims are dropped,
//! `X-Forwarded-For` is the address of the peer alone and `X-Forwarded-Proto` is the scheme of the listener: `https`
//! on a listener that ends TLS, `http` on any other. `X-Forwarded-Host` is the `Host` of the request whoever the peer
//! is, as the client wrote it: a route that sets another `Host` does so after that. `X-Request-ID` is the number of the
//! request, whoever the peer is: every such field that the client sent is removed, and one with the number that the
//! record of the request has is put in. The response to the client gets the same field with the same number in its
//! place (see `session`).
//!
//! The server is chosen by the group (see `group`); for a group with `balance` `hash` by a key that is made of the
//! address that stands for the client (`Forward::client`), or of a field or a cookie of the request as it came, before
//! the edits of the route are made, so that no edit changes which server a client goes to. For a group with `sticky`
//! the first try goes to the server that the cookie of the request names, which is read from the fields as the client
//! sent them too, if that server can be chosen. The head of the answer of a group with `sticky` is made to carry the
//! cookie that names the server that answered, after the edits of the route are made to it, so that no edit takes the
//! cookie away; so does the 101 of a handshake, and the answer to a HEAD request and a 304. An answer that the proxy
//! makes itself has none. The request is counted against the server from its choice on (`Server::count_request`), and
//! the count goes with the answer: it is taken off when the body of the answer has ended or is dropped, when the try
//! fails, and, for the 101 of a handshake, when the tunnel is over (`Switch`). The connection to it is the newest one
//! that waits for that server in the pool of the group and is ready, or a new one (see `connect`; over TLS if the group
//! has `tls`). It goes back to the pool when the body of the answer has been read to its end and nothing in the
//! exchange ended it; a body that is dropped before its end ends the connection.
//! A pooled connection that fails before any byte of an answer was read may have been closed by the server while it
//! waited: a request that does no harm when it is sent twice (GET, HEAD, OPTIONS, PUT, DELETE, TRACE) is then sent
//! once more on a new connection to the same server, and any other is not. A request whose body is read from the
//! client as it is sent is sent once, on a connection made for it, and after a failure goes on to the next server only
//! if the connection could not be made, for nothing was sent then. The server answers such a request after it has
//! read the body, so until the last piece of the body has been handed to the connection (see `upload`) the head of
//! the answer is due by the end of the request time only, and the connection is not held to `response_idle`, which
//! the pauses of a slow client in the body would use up: the client is held to `body_read` between two reads. A
//! server that is waited for in that time counts against no server. From the moment the last piece has been handed
//! on, the head is due `upstream_header` later, as for a request whose body is held, within the end of the request
//! time; a server that does not answer in that time fails the request (`Head`).
//!
//! A server fails a request when the connection to it is refused or reset, the server cannot be reached, or the
//! connection is not made within `upstream_connect` (`Connect`; over TLS the handshake is part of making the
//! connection, and a handshake that fails in any way, a certificate that is not trusted or is for another name
//! included, is such a failure), when the request cannot be sent, or the head of
//! the answer is not read within `upstream_header` or is cut off (`Send`, `Head`). The group counts such a failure
//! against the server, except one on a waiting connection that was not sent again: the server may only have closed
//! that connection while it waited. An answer whose head cannot be parsed, is longer than the limits for a head, or
//! is refused (`Invalid`), and any status the server gave, are not a failure of the server, and are never tried
//! again on another one: what a server answers can follow from the request (a path, `Origin` or `Cookie` that it
//! repeats into a long `Location` or `Set-Cookie`), so one request could otherwise take every server out of the
//! group. After a failure the request goes on to the next server of the group, which has not been tried, when the
//! connection could not be made (nothing was sent), or when the method does no harm when it is sent twice (the list
//! above). It does not go on after the head of an answer was returned: from then on the response is on its way to
//! the client, and this function has ended. At most as many servers are tried as the group has, within the time
//! that bounds the exchange. A request that no server could take is `Unavailable`.
//!
//! A server that answers before it has read the body of the request, as one that refuses an upload with 413 does, and
//! then closes the connection makes the sending fail. Its answer is what counts: the proxy goes on reading for half a
//! second after the failure, and an answer that comes is passed on like any other and is no failure of the server. If
//! none comes, the request could not be sent (`Send`, or `Head` when the server is silent).
//!
//! Two kinds of failure are not the fault of a server, so nothing is counted against one and the request is not
//! tried on another. A stage that the end of the request time cut short, or that was not started because that end
//! had been reached, is `Late`: a slow client may have used the time up, and it must not be able to take servers
//! out of the group by that. A connection that the proxy itself could not make (no descriptor, port or memory
//! left, a socket that cannot be set up) is `Local`: another server would fail in the same way.
//!
//! The answer is checked before it is passed on. A status outside 200..=599, unclear framing, and a `Connection`
//! field that is not a list of tokens or that names a field the answer must keep are refused, and the connection
//! to the upstream is dropped with it. A refused answer is never partly passed on. The fields that belong to the
//! connection with the upstream are removed, and the trailers of the answer are dropped. The response edits of the
//! route are made on the head that is left, so they do not reach an answer the proxy makes itself. A 101 is such an
//! answer that is refused, except to a handshake of a WebSocket: if its `Upgrade` is one line that is `websocket`
//! and its `Connection` lists `upgrade`, the head goes on with those two fields as fixed values and without a
//! length, and the connection to the upstream is not kept in the pool but handed over for a tunnel (`Switch`, see
//! `tunnel`); any other 101 is refused. Any other answer to the handshake is an answer like that to any request,
//! but for a handshake that the proxy wrote for an extended CONNECT of HTTP/2 or HTTP/3 (see `handshake`): its 101 must
//! have the accept of the key of the proxy, and goes to the client as a 200, and any other 2xx answer is refused.
//!
//! Every wait before the head of the answer ends at an absolute instant that is never extended, and a stage whose
//! end has already been reached does not start (see `Stage`). Informational responses are read over and not passed
//! on; the bytes read from the upstream up to the final head, they included, are capped as a whole.
//!
//! A server of a group with `health` is also asked a question of its own at an interval, apart from any request (see
//! `probe`).

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT_ENCODING, IF_RANGE, RANGE};
use http::{HeaderMap, HeaderValue, Method, Request, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::Full;
use hyper::body::Incoming;
use tokio::time::Instant;

use self::attempt::{Payload, attempt, failure_of_server, idempotent, may_go_on};
use self::fields::forwarded_fields;
use self::handshake::Handshake;
use crate::forward::client_ip;
use crate::forward::group::{Group, InUse, Tried};
use crate::forward::pool::{Lease, Pool};
use crate::forward::rewrite::Rewrite;
use crate::forward::tunnel::Switch;
use crate::inbound::conn::Ctx;
use crate::inbound::upload::{Cut, Upload};
use crate::inspect::driver::BodyHold;

mod attempt;
mod fields;
mod handshake;
mod head;
mod probe;

pub use self::attempt::Dispatched;
pub(super) use self::attempt::head_cap;
pub(super) use self::fields::{CLIENT_CLAIMS, REQUEST_HOP, RESPONSE_HOP};
pub use self::handshake::Websocket;
pub(super) use self::probe::{Ask, probe};

/// An allowed request, as it is forwarded. `body` is the body, or its first bytes if it goes on in `upload`, which is
/// read from the client as the upstream takes it. `peer` is the address of the connection the request came on, and
/// `client` the address that stands for the client: the peer, or what a trusted peer says (see `client_ip`). `https`
/// is true when the listener ended TLS. `websocket` is how the request asks for a WebSocket, if it does and the route
/// lets one through. `id` is the number of the request, which the upstream gets in `X-Request-ID`.
pub struct Forward {
    pub method: Method,
    pub uri: Uri,
    pub fields: HeaderMap,
    pub body: Arc<BodyHold>,
    pub upload: Option<Upload>,
    pub peer: SocketAddr,
    pub client: IpAddr,
    pub https: bool,
    pub websocket: Option<Websocket>,
    /// The upstream is asked for a whole answer that is not coded (`Accept-Encoding: identity`, no `Range` and no
    /// `If-Range`), whatever the client asked for, so that the answer can be inspected. The edits of the route come
    /// after, so a route that sets one of the fields has its way.
    pub identity: bool,
    pub id: String,
}

/// The upstream's response body without its trailers. At its end the connection to the upstream goes back to the
/// pool, if the exchange allows it. Dropping the body before that ends the connection. The body of a 101 is empty and
/// holds the connection as a `Switch`, which is taken out before the response is passed on.
pub struct OriginBody {
    body: Incoming,
    /// The connection, until the body has ended.
    lease: Option<Lease>,
    pool: Pool,
    /// Nothing in the answer ends the connection.
    reuse: bool,
    switch: Option<Switch>,
    /// The request, counted against its server until the body has ended. The 101 of a handshake has none: the
    /// `Switch` has it.
    in_use: Option<InUse>,
}

impl OriginBody {
    /// The answer may take long: the upstream may be silent for `idle` from now on, until the connection goes back
    /// to the pool, which sets the limit of the wait there.
    pub fn stream(&self, idle: Duration) {
        if let Some(lease) = &self.lease {
            lease.gauge.restart(idle);
        }
    }

    /// The connection to the upstream, if the answer was the 101 of a handshake.
    pub fn take_switch(&mut self) -> Option<Switch> {
        self.switch.take()
    }

    /// Keeps the request counted against its server until the answer is over: until the body has ended or is dropped,
    /// and, for the 101 of a handshake, until the tunnel is over. An answer that is over already (one without a body
    /// ends with its head) leaves nothing to keep it for.
    fn count(&mut self, in_use: InUse) {
        if let Some(switch) = self.switch.as_mut() {
            switch.count(in_use);
        } else if self.lease.is_some() {
            self.in_use = Some(in_use);
        }
    }

    /// The body has ended: the request is no longer counted against its server, and the connection goes back to the
    /// pool, or is closed if the answer ended it.
    fn end(&mut self) {
        self.in_use = None;
        if let Some(lease) = self.lease.take()
            && self.reuse
        {
            self.pool.put(lease);
        }
    }
}

impl Body for OriginBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        loop {
            match Pin::new(&mut this.body).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) if frame.is_trailers() => {}
                Poll::Ready(Some(Ok(frame))) => {
                    // The server side stops asking for frames once the end is known, so it is looked for here.
                    if this.body.is_end_stream() {
                        this.end();
                    }
                    return Poll::Ready(Some(Ok(frame)));
                }
                Poll::Ready(None) => {
                    this.end();
                    return Poll::Ready(None);
                }
                other => return other,
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// Why a request got no response head from the upstream. `Late` and `Local` are answered with 503, the others with
/// 502.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginError {
    /// No server of the group could be tried: each one is left out, drained, or found unhealthy by the checks.
    Unavailable,
    /// The connection to the upstream was refused or reset, could not be reached, or was not made in time.
    Connect,
    /// The request could not be sent: the connection failed before any byte of an answer had been read.
    Send,
    /// The head of the answer did not arrive in time, or the connection ended or was reset after it began.
    Head,
    /// The head of the answer cannot be parsed, is longer than the limits for a head (its size, the number of its
    /// fields, the bytes read up to the final head), or is valid HTTP but is refused. The server did answer.
    Invalid,
    /// The time of the request was used up, in a stage of the exchange or before it began. No server is at fault.
    Late,
    /// The proxy could not make the connection for a reason of its own. No server is at fault.
    Local,
    /// The body of the request, which was read from the client as it was sent, failed on the client's side. The
    /// reason is with the caller (see `upload`).
    Body,
}

/// The request body: the inspected bytes, and, if the body goes on, the rest of it as the client sends it. It keeps
/// the share of the byte budget until hyper drops it, which is when the bytes are written or the connection is gone.
pub(super) struct Sent {
    bytes: Full<Bytes>,
    upload: Option<Upload>,
    /// The rest of the body was meant to go, and is not here: the body fails at once, rather than end as if it were
    /// whole.
    lost: bool,
    _hold: Arc<BodyHold>,
}

impl Sent {
    /// The body of one send. `streamed` tells that the rest of the body goes in `upload`, which only one send can
    /// have.
    fn new(hold: Arc<BodyHold>, upload: Option<Upload>, streamed: bool) -> Sent {
        Sent {
            bytes: Full::new(hold.bytes.clone()),
            lost: streamed && upload.is_none(),
            upload,
            _hold: hold,
        }
    }
}

impl Body for Sent {
    type Data = Bytes;
    type Error = Cut;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Cut>>> {
        let this = self.get_mut();
        if this.lost {
            return Poll::Ready(Some(Err(Cut)));
        }
        if let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut this.bytes).poll_frame(cx) {
            return Poll::Ready(Some(Ok(frame)));
        }
        let Some(upload) = this.upload.as_mut() else {
            return Poll::Ready(None);
        };
        upload.poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        !self.lost
            && self.bytes.is_end_stream()
            && self.upload.as_ref().is_none_or(Upload::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        match &self.upload {
            None => self.bytes.size_hint(),
            Some(upload) => upload
                .length()
                .map_or_else(SizeHint::default, SizeHint::with_exact),
        }
    }
}

/// A stage of the exchange with the upstream: the instant it ends at, and who set it, the stage itself (the time the
/// server may take) or the end of the request time.
#[derive(Clone, Copy)]
pub(super) struct Stage {
    pub(super) end: Instant,
    /// The limit of the stage comes before the end of the request time. When they are the same instant, the end of
    /// the request time is the one that counts.
    own: bool,
}

impl Stage {
    /// The stage that starts at `start` and lasts `len`, within `by`. A sum that does not fit into the clock counts
    /// as passed, and is not the fault of the server.
    pub(super) fn new(start: Instant, len: Duration, by: Instant) -> Stage {
        let own = start.checked_add(len);
        Stage {
            end: own.unwrap_or(start).min(by),
            own: own.is_some_and(|own| own < by),
        }
    }

    /// The stage that has no limit of its own and ends with the request time.
    pub(super) fn until(by: Instant) -> Stage {
        Stage {
            end: by,
            own: false,
        }
    }

    /// What it comes to when the time of the stage has run out: `error` if the limit of the stage ended it, `Late`
    /// if the end of the request time did.
    pub(super) fn ran_out(self, error: OriginError) -> OriginError {
        if self.own { error } else { OriginError::Late }
    }
}

/// True once `by` has been reached: a stage whose end is already here does not start.
pub(super) fn reached(by: Instant) -> bool {
    Instant::now() >= by
}

/// Sends the request to a server of the group and returns its checked response head; `by` bounds the whole exchange
/// up to the head, the tries on other servers included. The edits of `rewrite` are made once, before the first try,
/// on the request and, when a server has answered, on the head of the response. A request whose edits cannot be made
/// is not sent (`Send`, with no server).
pub async fn forward(
    f: Forward,
    group: &Group,
    rewrite: &Rewrite,
    ctx: &Ctx,
    by: Instant,
) -> Dispatched {
    let cfg = &ctx.setup.cfg;
    let Forward {
        method,
        uri,
        fields,
        body,
        upload,
        peer,
        client,
        https,
        websocket,
        identity,
        id,
    } = f;
    // The key and the cookie come from the fields as the client sent them: `forwarded_fields` and the edits of the
    // route change them.
    let key = group.key(client, &fields);
    let pinned = group.pinned(&fields);
    let trusted = client_ip::trusts(&cfg.trusted_proxies, peer.ip());
    // The key of a handshake that the proxy writes is made once, here, so that each try sends the same.
    let handshake = match websocket.map(Handshake::new).transpose() {
        Ok(handshake) => handshake,
        Err(error) => {
            return Dispatched {
                server: None,
                result: Err(error),
            };
        }
    };
    let made = forwarded_fields(
        fields,
        peer.ip(),
        trusted,
        cfg.upstream_keepalive == 0,
        handshake.as_ref(),
        https,
        &id,
    )
    .and_then(|mut fields| {
        if identity {
            fields.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
            fields.remove(RANGE);
            fields.remove(IF_RANGE);
        }
        rewrite.request(fields, uri).map_err(|_| OriginError::Send)
    });
    let (fields, uri) = match made {
        Ok(made) => made,
        Err(error) => {
            return Dispatched {
                server: None,
                result: Err(error),
            };
        }
    };
    let head_request = method == Method::HEAD;
    let payload = if upload.is_some() {
        Payload::Streamed
    } else {
        Payload::Held {
            again: idempotent(&method),
        }
    };
    let streamed = payload == Payload::Streamed;
    // The rest of the body is in one request only; `Sent` fails a request made without it.
    let upload = Mutex::new(upload);
    let request = || {
        let upload = upload.lock().unwrap_or_else(PoisonError::into_inner).take();
        let mut request = Request::new(Sent::new(body.clone(), upload, streamed));
        *request.method_mut() = method.clone();
        *request.uri_mut() = uri.clone();
        *request.version_mut() = Version::HTTP_11;
        *request.headers_mut() = fields.clone();
        request
    };

    let mut tried = Tried::default();
    let mut server = None;
    let mut error = OriginError::Unavailable;
    for _ in 0..group.len() {
        if reached(by) {
            // A try that cannot start for want of time is the fault of no server.
            error = OriginError::Late;
            break;
        }
        let Some(index) = group.pick(tried, Instant::now(), key.as_ref(), pinned.as_ref()) else {
            break;
        };
        tried.add(index);
        let chosen = group.server(index);
        // Dropped with the iteration if the try fails; the answer takes it if there is one.
        let in_use = chosen.count_request();
        server = Some(chosen.address());
        match attempt(
            chosen,
            cfg,
            &request,
            payload,
            head_request,
            handshake.as_ref(),
            by,
        )
        .await
        {
            Ok(mut response) => {
                rewrite.respond(response.headers_mut());
                group.stick(response.headers_mut(), index, pinned.as_ref(), https);
                response.body_mut().count(in_use);
                return Dispatched {
                    server,
                    result: Ok(response),
                };
            }
            Err(failed) => {
                error = failed.error;
                if failed.counted {
                    group.fail(index, Instant::now());
                }
                if !failure_of_server(error) || !may_go_on(error, payload) {
                    break;
                }
            }
        }
    }
    Dispatched {
        server,
        result: Err(error),
    }
}

#[cfg(test)]
pub(super) mod tests;
