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
//! may depend on whether the end of the stream reached the proxy together with the HEADERS frame.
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

use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use quinn::{RecvStream, SendStream, VarInt};
use tokio::io::{AsyncBufRead, BufReader};
use tokio::time::{Instant, timeout_at};

use super::body::{Fault, H3Body, Reader};
use super::control::Taken;
use super::request::{Builder, Malformed};
use super::respond::{self, Written};
use super::wire::code::{
    H3_FRAME_UNEXPECTED, H3_INTERNAL_ERROR, H3_MESSAGE_ERROR, H3_NO_ERROR, H3_REQUEST_INCOMPLETE,
    QPACK_DECOMPRESSION_FAILED,
};
use super::wire::frame::{Credit, Failure, Frame, Frames, Stream};
use super::wire::qpack::{self, Failure as Decoded};
use crate::inbound::answer::{Abort, Noted, Reply, answer};
use crate::inbound::conn::{ClientBody, Handled, Unanswered, after};
use crate::inbound::head::fields::{build, upstream_uri};
use crate::inbound::head::{Limits, Reject, Source};
use crate::inbound::session::{Progress, Session};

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

/// The requests of a connection: those that were read to their HEADERS, and those that are open.
#[derive(Default)]
pub struct Life {
    served: AtomicU64,
    active: AtomicU64,
}

impl Life {
    /// The requests that were read to their HEADERS frame, for the record of the connection.
    pub fn served(&self) -> u64 {
        self.served.load(Ordering::Relaxed)
    }

    /// No request is open.
    pub fn idle(&self) -> bool {
        self.active.load(Ordering::Acquire) == 0
    }
}

/// A request that is open: it is dropped with its response, or with the task of the stream if that ends without one.
struct Guard {
    link: Arc<Link>,
}

impl Guard {
    fn enter(link: &Arc<Link>) -> Guard {
        link.life.active.fetch_add(1, Ordering::AcqRel);
        Guard { link: link.clone() }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.link.life.active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Progress for Guard {}

/// A stream that the client opened for a request, and the address that it came from.
pub struct Open {
    pub send: SendStream,
    pub recv: RecvStream,
    pub remote: SocketAddr,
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
        let response = session.track(noted, answer(reply.status), self.start, self.guard);
        let idle = session.ctx.setup.cfg.response_idle;
        let written = respond::write(response, self.send, idle).await;
        let _ = self.reader.get_mut().stop(VarInt::from_u32(stop));
        (written == Written::Stalled).then_some(Cut::Stalled)
    }
}

/// The task of a stream of a request: what the connection is to be closed for, if the stream found it.
pub async fn serve(link: Arc<Link>, open: Open) -> Option<Cut> {
    let guard = Guard::enter(&link);
    let start = Instant::now();
    let Open {
        mut send,
        recv,
        remote,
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
    let mut no_body = fin_seen(&mut exchange.reader);
    let head = build(&parts, no_body, &exchange.link.limits, Source::Http3).and_then(|head| {
        parts.uri = upstream_uri(&head)?;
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
        send,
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
    let body = H3Body::new(
        Reader::new(reader, frames, length),
        no_body,
        link.max_header_list,
        fault.clone(),
    );
    // The request is handled for as long as the client wants the response: a stream that it stopped, or a connection
    // that is lost, drops it.
    let handled = {
        let mut handle = pin!(conn.handle(parts, ClientBody::http3(body)));
        let mut stopped = pin!(send.stopped());
        poll_fn(|cx| {
            if let Poll::Ready(handled) = handle.as_mut().poll(cx) {
                return Poll::Ready(Some(handled));
            }
            match stopped.as_mut().poll(cx) {
                Poll::Ready(_) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    };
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
    // No tunnel is made of a stream of HTTP/3: no request of it asks for one.
    if let Some(tunnel) = tunnel {
        tunnel.failed();
        session.note(&mut noted, start, 0);
        reset(send);
        return None;
    }
    match response {
        Ok(response) => {
            let cfg = &session.ctx.setup.cfg;
            let mut idle = cfg.response_idle;
            if let Some(stream) = &stream {
                session.lengthen(stream);
                idle = stream.idle;
            }
            let written =
                respond::write(session.track(noted, response, start, guard), send, idle).await;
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
