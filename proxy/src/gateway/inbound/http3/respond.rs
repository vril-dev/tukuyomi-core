//! The response of a request of HTTP/3, written to its stream.
//!
//! Hyper does this for a connection of HTTP/2, and the same is done here: the fields that belong to one connection of
//! HTTP/1.1 (`connection`, `proxy-connection`, `keep-alive`, `transfer-encoding`, `upgrade`, `te`, and the ones that a
//! `connection` field names) are left out; a `date` is added if there is none; a body that is not over and has a length
//! that is known gets a `content-length` if it has none (the response of the upstream has no length of its own: see
//! `forward::origin`); a response whose body is over at its head is a HEADERS frame and the end of the stream (an
//! answer of the proxy, one to HEAD, a 204, a 304); the body is written in DATA frames, the next frame of it asked for
//! when the one before has been taken in by the stream (which is how a client that reads slowly holds the body back);
//! and a body that fails ends the stream with a reset, not a clean end, so that the client does not take the response
//! for a whole one. The trailers and the responses of 1xx are not sent, as on a connection of HTTP/2.
//!
//! A stream that is dropped before its end is reset (`Sending`): quinn ends a stream that is dropped as if it had been
//! finished, which would show a response that was cut as a whole one. The code is `H3_INTERNAL_ERROR`, and
//! `H3_REQUEST_CANCELLED` for the response of a tunnel, which is the code that RFC 9220 gives to a tunnel
//! that ends abnormally.
//!
//! The 200 of a tunnel (an extended CONNECT that the upstream answered with its 101) is written by `open`: its head
//! alone, with no length, and the stream is left open and given back as a `Sending`, for the tunnel to write DATA
//! frames to and to end (see `stream::tunnel`). The record of the response is written when the head is written, and the
//! request stays open for as long as the tunnel lasts (see `stream`).
//!
//! The client may give up the response (a `STOP_SENDING`) or be lost while the body waits for the upstream, and not
//! only while a chunk is written: the wait ends then, as hyper's wait for the body of a stream of HTTP/2 ends at the
//! reset of the stream (`PipeToSendStream`), and the response is reset. The body is dropped with it, and the
//! connection to the upstream goes.
//!
//! The response is not over for the connection when its stream is finished: what is finished has to reach the client,
//! and the connection that is closed before it has can drop the end of it (quinn does not send what is not out yet
//! when it closes). The request stays open, by the value that `write` is given, until the client has taken the whole
//! stream in (`stopped` gives `None`), or has stopped it or been lost, for as long as `idle`; the record of the
//! response is written when the stream is finished, not later.
//!
//! A write has `idle` (`response_idle`, or the `idle` of the `stream` of the route) to be taken in by the stream: a
//! client that does not read leaves it waiting for the window of the stream, and the time that the body waits for the
//! upstream is not counted. A write that is not taken in within it ends the response, and the caller closes the
//! connection (`Written::Stalled`), as a connection of HTTP/2 is closed for a chunk that waits for the client for too
//! long: a client that did not read could otherwise hold a stream for each of `max_streams` for as long as it likes,
//! and ask for the next one at the price of a reset.

use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::task::Poll;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::Response;
use http::header::{CONNECTION, CONTENT_LENGTH, DATE, HeaderMap, HeaderName};
use http::response::Parts;
use http_body::Body;
use quinn::{SendStream, VarInt};
use tokio::time::timeout;

use super::wire::code::H3_INTERNAL_ERROR;
use super::wire::frame::{DATA, HEADERS, write_head};
use super::wire::qpack::encode;
use crate::inbound::session::{Progress, Tracked};
use crate::log::time::http_date;

/// The fields of a response that belong to one connection of HTTP/1.1.
const OF_THE_CONNECTION: [&str; 6] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "te",
];

/// A stream that is reset if it is dropped before its end.
pub(super) struct Sending {
    stream: SendStream,
    ended: bool,
    /// The code that a drop before the end resets the stream with.
    code: u32,
}

/// How a write to the stream ended.
pub(super) enum Sent {
    Taken,
    /// The stream cannot take them: the client stopped it, or the connection is lost.
    Broken,
    /// The stream did not take them within the time.
    Late,
}

/// How the writing of a response ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Written {
    /// The whole response was written and the stream was ended.
    Done,
    /// The stream was reset: the body failed, or the client does not take the response any more.
    Reset,
    /// The stream did not take a chunk in time: the connection is to be closed.
    Stalled,
}

impl Sending {
    fn new(stream: SendStream, code: u32) -> Sending {
        Sending {
            stream,
            ended: false,
            code,
        }
    }

    /// Writes the chunks in full, within `idle`.
    async fn write(&mut self, chunks: &mut [Bytes], idle: Duration) -> Sent {
        match timeout(idle, self.stream.write_all_chunks(chunks)).await {
            Ok(Ok(())) => Sent::Taken,
            Ok(Err(_)) => Sent::Broken,
            Err(_) => Sent::Late,
        }
    }

    /// The same write, as a future that owns the stream and gives it back, for a caller that keeps the write it has
    /// begun in a state of its own (see `stream::tunnel`). The stream is reset if the future is dropped before it ends.
    pub(super) async fn send(mut self, mut chunks: [Bytes; 2], idle: Duration) -> (Sending, Sent) {
        let sent = self.write(&mut chunks, idle).await;
        (self, sent)
    }

    /// Ends the stream: the client reads the end of the response.
    pub(super) fn finish(&mut self) -> bool {
        self.ended = true;
        self.stream.finish().is_ok()
    }
}

impl Drop for Sending {
    fn drop(&mut self) {
        if !self.ended {
            let _ = self.stream.reset(VarInt::from_u32(self.code));
        }
    }
}

/// Writes `response` to `stream`, to its end. A chunk has `idle` to be taken in, and so has the end of the stream, which
/// `open` is held for. `open` is dropped when the response is over, whatever came of it.
pub async fn write<G, O>(
    response: Response<Tracked<G>>,
    stream: SendStream,
    idle: Duration,
    open: O,
) -> Written
where
    G: Unpin + Progress,
{
    let mut sending = Sending::new(stream, H3_INTERNAL_ERROR);
    let mut stopped = pin!(sending.stream.stopped());
    let (parts, mut body) = response.into_parts();
    let ended = body.is_end_stream();
    let length = if ended {
        None
    } else {
        body.size_hint().exact()
    };
    let mut head = [Bytes::from(head_frame(&parts, length))];
    match sending.write(&mut head, idle).await {
        Sent::Taken => {}
        Sent::Broken => return Written::Reset,
        Sent::Late => return Written::Stalled,
    }
    while !body.is_end_stream() {
        // The wait for the next frame ends if the client stops the stream or the connection is lost.
        let next = poll_fn(|cx| {
            if stopped.as_mut().poll(cx).is_ready() {
                return Poll::Ready(None);
            }
            Pin::new(&mut body).poll_frame(cx).map(Some)
        })
        .await;
        let Some(next) = next else {
            return Written::Reset;
        };
        let Some(frame) = next else {
            break;
        };
        // A body that fails ends the response with a reset; the trailers are not sent.
        let Ok(frame) = frame else {
            return Written::Reset;
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        let mut head = Vec::with_capacity(9);
        write_head(&mut head, DATA, data.len());
        match sending.write(&mut [Bytes::from(head), data], idle).await {
            Sent::Taken => {}
            Sent::Broken => return Written::Reset,
            Sent::Late => return Written::Stalled,
        }
    }
    if !sending.finish() {
        return Written::Reset;
    }
    // The record of the response is written now, and the request stays open until the client has taken it in.
    drop(body);
    let _ = timeout(idle, stopped).await;
    drop(open);
    Written::Done
}

/// Writes the head of `response` to `stream` and leaves the stream open, for a response that starts a tunnel: it has no
/// length and no end of its own (its body is over: it is that of the 101 of the upstream). The stream is given back as
/// a `Sending`, to be ended by the one that takes it on; if that is dropped before it ends the stream, the stream is
/// reset with `abort`. The record of the response is written as soon as the head is written, or has failed to be.
pub async fn open<G>(
    response: Response<Tracked<G>>,
    stream: SendStream,
    idle: Duration,
    abort: u32,
) -> Result<Sending, Written>
where
    G: Unpin + Progress,
{
    let mut sending = Sending::new(stream, abort);
    let (parts, body) = response.into_parts();
    let mut head = [Bytes::from(head_frame(&parts, None))];
    match sending.write(&mut head, idle).await {
        Sent::Taken => {}
        Sent::Broken => return Err(Written::Reset),
        Sent::Late => return Err(Written::Stalled),
    }
    drop(body);
    Ok(sending)
}

/// The HEADERS frame of a response with the head `parts`. `length` is the length of the body, if it is not over and
/// has one that is known.
fn head_frame(parts: &Parts, length: Option<u64>) -> Vec<u8> {
    let mut section = Vec::with_capacity(256);
    encode::begin(&mut section);
    encode::field(&mut section, b":status", parts.status.as_str().as_bytes());
    let named = connection_names(&parts.headers);
    for (name, value) in &parts.headers {
        if OF_THE_CONNECTION.contains(&name.as_str()) || named.contains(name) {
            continue;
        }
        encode::field(&mut section, name.as_str().as_bytes(), value.as_bytes());
    }
    if !parts.headers.contains_key(DATE) {
        let date = http_date(SystemTime::now());
        encode::field(&mut section, b"date", date.as_bytes());
    }
    if let Some(length) = length
        && !parts.headers.contains_key(CONTENT_LENGTH)
    {
        encode::field(
            &mut section,
            b"content-length",
            length.to_string().as_bytes(),
        );
    }
    let mut out = Vec::with_capacity(section.len() + 9);
    write_head(&mut out, HEADERS, section.len());
    out.extend_from_slice(&section);
    out
}

/// The names that the `connection` fields of a response list.
fn connection_names(headers: &HeaderMap) -> Vec<HeaderName> {
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|list| list.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect()
}

#[cfg(test)]
mod tests;
