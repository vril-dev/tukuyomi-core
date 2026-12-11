//! One request of a connection of HTTP/3, from its HEADERS frame to the end of its response, and what the streams of
//! a connection share.
//!
//! The task of a request stream reads the HEADERS frame within `head_read` (and `request_total`): if it does not come
//! in time the stream is answered with 408, and if it is longer than `max_header_list` with 431 without reading it. The
//! field section is decoded line by line into the parts of a request (see `request`) within the same size. A section
//! that cannot be decoded is a fault of the connection (`QPACK_DECOMPRESSION_FAILED`: RFC 9204, section 2.2.3 has it
//! for a reference to an entry that the table does not have, which is every reference to the dynamic table here, and
//! the proxy ends the connection the same way for any other section that it cannot read), and a request that is
//! malformed is answered with 400. An answer is a response like any other, written to the stream and ended, and the
//! part of the request that was not read is stopped (`H3_MESSAGE_ERROR` for a request that is malformed, `H3_NO_ERROR`
//! for one that was too large to be read).
//!
//! The stream is then looked at once, without a wait, for its end (`fin_seen`): a request that ended with its HEADERS
//! frame has no body, as one of HTTP/2 whose HEADERS frame carried the end of the stream. A wait would hold a client
//! that sends its HEADERS and waits for an answer to `Expect: 100-continue` back, and the body would be read before
//! the request has its share of the bytes. A request whose end is not seen yet is taken to have a body that may be
//! empty, as one of HTTP/2 that ends with an empty DATA frame is: whether the upstream is sent a `Content-Length: 0`
//! may depend on whether the end of the stream reached the proxy together with the HEADERS frame. An extended CONNECT
//! is not looked at: its stream is the tunnel, and its end is no end of a body.
//!
//! A request whose head has `content-length: 0` and whose end is not seen yet is not taken to be done: `conn` reads no
//! body of no length, so nothing would see a DATA frame that came after the head, and the request would be handled as
//! one that has none. The stream is read to the frame that follows, within `body_read` (and `request_total`). A DATA
//! frame with no payload is passed over; one with a payload is answered with 400 and its stream stopped with
//! `H3_MESSAGE_ERROR`; the end of the stream makes the request one that has no body; a trailer section is of no use to
//! a body of no length and is not read further; a client that sends nothing in time is answered with 408. No
//! `Expect: 100-continue` waits for the answer to a request that has no body (RFC 9110, section 10.1.1), so what is
//! said above of the wait does not hold for it.
//!
//! The head of the request is made as for a stream of HTTP/2 (`head::fields`), and the request is handled by `conn`
//! with the body that the stream carries (see `body`). While it is handled the stream is watched for the client
//! giving up the response (a `STOP_SENDING`, which browsers send when they cancel, and the loss of the connection):
//! the request is dropped then, with the record of a request that was dropped before its answer (see `Unanswered`),
//! and the connection to the upstream goes with it. A reset of the request side of the stream is seen by the read of
//! the body, which the same record follows. Two forms of it are not seen while the request is handled, those in which
//! the client sends a RESET_STREAM and no STOP_SENDING (a browser that cancels sends both): a reset after the body has
//! been read to its end, which the transport does not take, and a reset while nobody reads the body (the upload waits
//! for the upstream, say), which the next read of the body sees. The request goes on until then, under the times that
//! every request has. The response is written when it is ready (see `respond`), and a client that does not take it in
//! within `response_idle` (the `idle` of the `stream` of the route, if there is one) has its connection closed.
//!
//! An extended CONNECT (RFC 9220) is a request for a WebSocket: its head is that of the handshake of HTTP/1.1 (the
//! upstream is sent a GET) and `conn` gets a body with nothing in it. The task keeps the stream of the request, with
//! the frames that were read from it, to read the tunnel from once the response is given: until then what the client
//! sends stays in the window of the stream, and the upstream is sent none of it before it has answered with its 101.
//! The stream is looked at, for a RESET_STREAM that the client sends with no STOP_SENDING (a browser sends both), until
//! a byte or the end of it is seen: the request is dropped then as it is for a STOP_SENDING. A client that has sent
//! something before it resets is seen by the first read of the tunnel, and one that ends its stream right after its
//! head is no less a tunnel. (`RecvStream::received_reset` is not used for this: it leaves a waker of the stream in the
//! connection that the read of the stream to its end does not take out, and quinn asserts that when the stream is
//! dropped.) A request that `conn` answers with a tunnel is answered with the 200 of the head alone, and the task goes
//! on as the tunnel (see `tunnel`) for as long as it lasts, under the times that the `stream` of the route gives it,
//! and, if the tunnel ended its response, until the client has taken that in, as for any response (see `respond`). Any
//! other answer to an extended CONNECT is written as it is, but a 2xx: the client would take that for the start of a
//! tunnel, so the stream is reset, with the record of the request as the only trace (a rule that blocks with a 2xx
//! status is one such answer).
//!
//! A request is open (it has a `Guard`, which `drive` counts) from the moment its stream is taken by the connection,
//! before the task of the stream has run, until its response has reached the client: the guard of the response is
//! dropped with the record of it, when the stream of the response is finished, and a second one (`again`) is held by
//! the response while the client takes the stream in (see `respond`), or by the tunnel for as long as it lasts. A
//! request of a route with a `stream` is the last that the connection serves: the connection is wound down when its
//! response begins. The tunnel of an extended CONNECT is not: a browser puts other requests on the connection that it
//! opened.

use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use http::Method;
use quinn::{RecvStream, SendStream, VarInt};
use tokio::io::{AsyncBufRead, BufReader};
use tokio::time::{Instant, timeout_at};

use super::body::{Fault, H3Body, Reader};
use super::control::Taken;
use super::request::{Builder, Malformed};
use super::respond::{self, Written};
use super::wire::code::{
    H3_FRAME_UNEXPECTED, H3_INTERNAL_ERROR, H3_MESSAGE_ERROR, H3_NO_ERROR, H3_REQUEST_CANCELLED,
    H3_REQUEST_INCOMPLETE, QPACK_DECOMPRESSION_FAILED,
};
use super::wire::frame::{Credit, Failure, Frame, Frames, Stream};
use super::wire::qpack::{self, Failure as Decoded};
use crate::inbound::answer::{Abort, Noted, Reply, answer};
use crate::inbound::conn::{ClientBody, Handled, Unanswered, after};
use crate::inbound::head::fields::{build, upstream_uri};
use crate::inbound::head::{Limits, Reject, Source};
use crate::inbound::session::Session;

mod life;
mod tunnel;

pub use self::life::{Guard, Life};
use self::tunnel::H3Tunnel;

/// The bytes that a read of a stream takes at once: the head of a frame at the least is read from them.
const READ_BUFFER: usize = 4096;

/// What a task of a stream asks of its connection: that it be closed.
pub enum Cut {
    /// A fault of the connection, with the code that it is closed with.
    Fault(u32),
    /// A response that the client does not take in time.
    Stalled,
}

/// What the streams of a connection share.
pub struct Link {
    pub session: Arc<Session>,
    pub life: Life,
    /// The frames of unknown types that the control stream of the client may still have.
    pub credit: Arc<Credit>,
    /// The streams of the client that were taken.
    pub taken: Taken,
    pub limits: Limits,
    /// The size of a field section of a request.
    pub max_header_list: usize,
}

/// A stream that the client opened for a request, and the address that it came from.
pub struct Open {
    pub send: SendStream,
    pub recv: RecvStream,
    pub remote: SocketAddr,
    pub guard: Guard,
}

/// A request that is read, and has not been handed to `conn`.
struct Exchange {
    link: Arc<Link>,
    send: SendStream,
    reader: BufReader<RecvStream>,
    remote: SocketAddr,
    start: Instant,
    guard: Guard,
}

impl Exchange {
    /// Answers the request with `reply`, ends the stream, and stops what the client still sends with `stop`.
    async fn refuse(mut self, reply: Reply, stop: u32) -> Option<Cut> {
        let session = &self.link.session;
        let noted = Noted::new(session.ctx.shared.ids.mint(), reply, self.remote.ip());
        let delivery = self.guard.again();
        let response = session.track(noted, answer(reply.status), self.start, self.guard);
        let idle = session.ctx.setup.cfg.response_idle;
        let written = respond::write(response, self.send, idle, delivery).await;
        let _ = self.reader.get_mut().stop(VarInt::from_u32(stop));
        (written == Written::Stalled).then_some(Cut::Stalled)
    }
}

/// The task of a stream of a request: what the connection is to be closed for, if the stream found it.
pub async fn serve(link: Arc<Link>, open: Open) -> Option<Cut> {
    let start = Instant::now();
    let Open {
        mut send,
        recv,
        remote,
        guard,
    } = open;
    let cfg = &link.session.ctx.setup.cfg;
    let head_by = after(start, cfg.head_read).min(after(start, cfg.request_total));
    let mut reader = BufReader::with_capacity(READ_BUFFER, recv);
    let mut frames = Frames::new(Stream::Request, link.max_header_list);
    let read = timeout_at(head_by, frames.next(&mut reader)).await;
    let section = match read {
        Ok(Ok(Some(Frame::Headers(section)))) => section,
        // `Frames` gives no other frame first.
        Ok(Ok(_)) => return Some(Cut::Fault(H3_FRAME_UNEXPECTED)),
        // A stream that ends or is reset before its head is no request. Its response is reset: quinn ends a stream that
        // is dropped as if it had been finished, and the client would take that for an empty response.
        Ok(Err(Failure::Incomplete | Failure::Reset)) => {
            let _ = send.reset(VarInt::from_u32(H3_REQUEST_INCOMPLETE));
            return None;
        }
        // The connection is lost: nobody is left to answer.
        Ok(Err(Failure::Lost)) => return None,
        Ok(Err(Failure::TooLarge)) => {
            link.life.served.fetch_add(1, Ordering::Relaxed);
            let exchange = Exchange {
                link,
                send,
                reader,
                remote,
                start,
                guard,
            };
            return exchange
                .refuse(Reply::of(Reject::FieldsTooLarge), H3_NO_ERROR)
                .await;
        }
        Ok(Err(failure)) => return failure.connection_code().map(Cut::Fault),
        Err(_) => {
            link.life.served.fetch_add(1, Ordering::Relaxed);
            let exchange = Exchange {
                link,
                send,
                reader,
                remote,
                start,
                guard,
            };
            return exchange
                .refuse(Reply::of(Reject::Timeout), H3_NO_ERROR)
                .await;
        }
    };
    link.life.served.fetch_add(1, Ordering::Relaxed);
    link.credit.give();
    let max_header_list = link.max_header_list;
    let exchange = Exchange {
        link,
        send,
        reader,
        remote,
        start,
        guard,
    };
    let mut builder = Builder::new();
    let decoded = qpack::decode(&section, max_header_list, |name, value| {
        builder.field(name, value)
    });
    drop(section);
    match decoded {
        Ok(()) => {}
        Err(Decoded::Invalid) => return Some(Cut::Fault(QPACK_DECOMPRESSION_FAILED)),
        Err(Decoded::TooLarge) => {
            return exchange
                .refuse(Reply::of(Reject::FieldsTooLarge), H3_NO_ERROR)
                .await;
        }
        Err(Decoded::Refused(Malformed)) => {
            return exchange
                .refuse(Reply::of(Reject::BadRequest), H3_MESSAGE_ERROR)
                .await;
        }
    }
    let Ok(mut parts) = builder.finish() else {
        return exchange
            .refuse(Reply::of(Reject::BadRequest), H3_MESSAGE_ERROR)
            .await;
    };
    let mut exchange = exchange;
    // An extended CONNECT has no body: its stream is the tunnel, which does not end with the request.
    let connect = parts.method == Method::CONNECT;
    let mut no_body = connect || fin_seen(&mut exchange.reader);
    let head = build(&parts, no_body, &exchange.link.limits, Source::Http3).and_then(|head| {
        parts.uri = upstream_uri(&head)?;
        // No CONNECT but the extended one for a WebSocket is a head, and the upstream is sent a GET for it.
        if connect {
            parts.method = Method::GET;
        }
        Ok(head)
    });
    let head = match head {
        Ok(head) => head,
        Err(reject) => {
            let stop = if reject == Reject::BadRequest {
                H3_MESSAGE_ERROR
            } else {
                H3_NO_ERROR
            };
            return exchange.refuse(Reply::of(reject), stop).await;
        }
    };
    if head.content_length() == Some(0) && !no_body {
        let cfg = &exchange.link.session.ctx.setup.cfg;
        let by = after(Instant::now(), cfg.body_read).min(after(start, cfg.request_total));
        match timeout_at(by, after_empty(&mut frames, &mut exchange.reader)).await {
            Ok(Ok(None)) => no_body = true,
            Ok(Ok(Some(Frame::Trailers(_)))) => {}
            Ok(Ok(Some(Frame::Data(_)))) | Ok(Err(Failure::TooLarge)) => {
                let reply = Reply::rejected(400, "malformed body");
                return exchange.refuse(reply, H3_MESSAGE_ERROR).await;
            }
            // `Frames` gives no other frame after the first.
            Ok(Ok(Some(_))) => return Some(Cut::Fault(H3_FRAME_UNEXPECTED)),
            // As for a stream that ends or is reset before its head.
            Ok(Err(Failure::Incomplete | Failure::Reset)) => {
                let _ = exchange.send.reset(VarInt::from_u32(H3_REQUEST_INCOMPLETE));
                return None;
            }
            Ok(Err(Failure::Lost)) => return None,
            Ok(Err(failure)) => return failure.connection_code().map(Cut::Fault),
            Err(_) => {
                let reply = Reply::rejected(408, "body not received in time");
                return exchange.refuse(reply, H3_NO_ERROR).await;
            }
        }
    }
    let Exchange {
        link,
        mut send,
        reader,
        remote,
        start,
        guard,
    } = exchange;
    let session = &link.session;
    let length = head.content_length();
    let conn = session.conn(head, remote, start);
    let _unanswered = Unanswered::new(&conn, session, start);
    let fault = Arc::new(Fault::default());
    // The stream of an extended CONNECT is not the body of its request: the task keeps it for the tunnel, if there is
    // one, and the body that `conn` is given has nothing in it.
    let mut kept = None;
    let body = if connect {
        kept = Some((reader, frames));
        H3Body::none()
    } else {
        H3Body::new(
            Reader::new(reader, frames, length),
            no_body,
            link.max_header_list,
            fault.clone(),
        )
    };
    // The request is handled for as long as the client wants the response: a stream that it stopped, or a connection
    // that is lost, drops it, and so does a reset of the stream that the task keeps (see the module documentation).
    let mut cancelled = false;
    let handled = {
        let mut handle = pin!(conn.handle(parts, ClientBody::http3(body)));
        let mut stopped = pin!(send.stopped());
        let mut looking = connect;
        let cancelled = &mut cancelled;
        poll_fn(|cx| {
            if let Poll::Ready(handled) = handle.as_mut().poll(cx) {
                return Poll::Ready(Some(handled));
            }
            if stopped.as_mut().poll(cx).is_ready() {
                return Poll::Ready(None);
            }
            if looking && let Some((reader, _)) = kept.as_mut() {
                match Pin::new(reader).poll_fill_buf(cx) {
                    Poll::Pending => {}
                    Poll::Ready(Err(_)) => {
                        *cancelled = true;
                        return Poll::Ready(None);
                    }
                    // Bytes or the end of the stream: the stream is not looked at again, and what was read stays in
                    // the buffer for the tunnel.
                    Poll::Ready(Ok(_)) => looking = false,
                }
            }
            Poll::Pending
        })
        .await
    };
    // What the client still sends of the stream of a tunnel is stopped when this is dropped, as the body does.
    let reader = kept.map(|(reader, frames)| Reader::new(reader, frames, None));
    if cancelled {
        // As for a stream that is reset before its head: a response that is dropped would show as an empty one.
        let _ = send.reset(VarInt::from_u32(H3_REQUEST_INCOMPLETE));
        return None;
    }
    let Handled {
        mut noted,
        response,
        tunnel,
        stream,
    } = handled?;
    // What the body found is a fault of the connection, whatever the answer is.
    if let Some(code) = fault.get() {
        session.note(&mut noted, start, 0);
        return Some(Cut::Fault(code));
    }
    if let Some(tunnel) = tunnel {
        // Only the head of an extended CONNECT, whose stream was kept, gets a tunnel from `conn`.
        let (Some(reader), Ok(response)) = (reader, response) else {
            tunnel.failed();
            session.note(&mut noted, start, 0);
            reset(send);
            return None;
        };
        let cfg = &session.ctx.setup.cfg;
        session.lengthen(tunnel.stream());
        // The tunnel is a request that is open for as long as it lasts.
        let open = guard.again();
        let response = session.track(noted, response, start, guard);
        let stopped = send.stopped();
        let sending =
            match respond::open(response, send, cfg.response_idle, H3_REQUEST_CANCELLED).await {
                Ok(sending) => sending,
                Err(written) => {
                    tunnel.failed();
                    return (written == Written::Stalled).then_some(Cut::Stalled);
                }
            };
        let idle = tunnel.stream().idle;
        let mut client = H3Tunnel::new(reader, sending, stopped, fault.clone());
        tunnel.run(&mut client, Bytes::new(), cfg).await;
        // The end of the response that the tunnel gave has to reach the client before the request counts as done, as
        // for any response (see `respond`).
        client.delivered(idle).await;
        drop(client);
        drop(open);
        return fault.get().map(Cut::Fault);
    }
    match response {
        // A 2xx is the head of a tunnel to a client of an extended CONNECT, which is waiting to send its bytes: a
        // rule that blocks with a 2xx status, say, has no tunnel to give. The record of the request is the only one.
        Ok(response) if connect && response.status().is_success() => {
            session.note(&mut noted, start, 0);
            reset(send);
            None
        }
        Ok(response) => {
            let cfg = &session.ctx.setup.cfg;
            let mut idle = cfg.response_idle;
            if let Some(stream) = &stream {
                session.lengthen(stream);
                link.life.wind_down();
                idle = stream.idle;
            }
            let delivery = guard.again();
            let response = session.track(noted, response, start, guard);
            let written = respond::write(response, send, idle, delivery).await;
            (written == Written::Stalled).then_some(Cut::Stalled)
        }
        Err(Abort) => {
            session.note(&mut noted, start, 0);
            reset(send);
            None
        }
    }
}

/// Ends the response with a reset: the request is answered with nothing.
fn reset(mut send: SendStream) {
    let _ = send.reset(VarInt::from_u32(H3_INTERNAL_ERROR));
}

/// The first frame of a body that its head declared empty, other than a DATA frame with no payload: none if the stream
/// ends first.
async fn after_empty(
    frames: &mut Frames,
    reader: &mut BufReader<RecvStream>,
) -> Result<Option<Frame>, Failure> {
    loop {
        match frames.next(reader).await? {
            Some(Frame::Data(0)) => {}
            frame => return Ok(frame),
        }
    }
}

/// Whether the end of the stream is there already: one look at the stream, with no wait.
fn fin_seen<R: AsyncBufRead + Unpin>(reader: &mut R) -> bool {
    let mut cx = Context::from_waker(Waker::noop());
    matches!(Pin::new(reader).poll_fill_buf(&mut cx), Poll::Ready(Ok(bytes)) if bytes.is_empty())
}
