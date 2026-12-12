//! The body of a request that a stream of HTTP/3 carries, as `ClientBody` hands it to `conn` and `upload`.
//!
//! The body is read from the frames of the stream after its HEADERS frame: the payload of the DATA frames in pieces,
//! then the trailer section if there is one. It reads nothing until it is asked for a frame, for what the stream is
//! read of lets the client send more (QUIC widens its window by what is read), so the bytes that `conn` has not made
//! room for stay in the window of the stream. The time that a frame has is not here either: `conn` and `upload` set
//! it from outside, and drop the future of a frame that is not ready in time. The reading of the frames is not safe
//! to cancel (a half read head of a frame would be lost), so the body keeps the read that it has begun in itself, and
//! the next frame goes on with it. A body that had ended with the head of its request (the stream ended with it) has
//! nothing to read.
//!
//! The body is no longer than the `content-length` that the head of its request has, if it has one (RFC 9114, section
//! 4.1.2). A DATA frame that would take it over is refused when its head is read, before any of its payload is, as h2
//! refuses a DATA frame of a stream of HTTP/2 that does that, and what the client still sends is stopped with
//! `H3_MESSAGE_ERROR`. A body that ends short of its length is for `conn` and `upload` to find, as they do for any
//! other protocol. The last bytes of a body that has its length are not handed over before the head of the frame that
//! follows them is read, for `upload` stops reading a body at its length and would not see a DATA frame behind it: the
//! body fails with those bytes unsent, and the upstream gets a request that is cut short. The frame that was found is
//! kept for the next read. A client that sends nothing after the last bytes (not even the end of the stream) has the
//! time that every read of a body has, as it has when `conn` reads a body whole.
//!
//! A read that fails is told apart like that of the body of a connection of HTTP/1.1 or HTTP/2: the client reset the
//! stream or the connection is lost (`Gone`), or the body is not valid (`Malformed`: a DATA frame that takes it over
//! its length, or a trailer section that is over the size of a section). A fault of the frames or of QPACK is one of
//! the whole connection, which is to be closed with the code of the fault (RFC 9114, section 7.1): the body tells it
//! in a `Fault`, which the task of the stream reads once the request is over, and the reader of the body is told that
//! the client is gone.
//!
//! The stream of an extended CONNECT is not a body: its request is given `H3Body::none()`, which has nothing to read,
//! and its `Reader` is read as the bytes of the tunnel (see `stream::tunnel`), with no length. Such a stream is stopped
//! with `H3_NO_ERROR` when its reader is dropped, as any other that is not read to its end.

use std::future::Future;
use std::mem;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::HeaderMap;
use http_body::{Body, Frame};
use quinn::{RecvStream, VarInt};
use tokio::io::BufReader;

use super::request::header;
use super::wire::code::{H3_MESSAGE_ERROR, H3_NO_ERROR, QPACK_DECOMPRESSION_FAILED};
use super::wire::frame::{Failure, Frame as H3Frame, Frames};
use super::wire::qpack::{self, Failure as Decoded};
use crate::inbound::conn::BodyError;

/// The bytes that a piece of the payload of a DATA frame may have.
const PIECE: usize = 8192;

/// The code that the connection is to be closed with, if the stream found a fault of the connection while it read.
#[derive(Default)]
pub struct Fault {
    code: AtomicU32,
}

impl Fault {
    pub(super) fn set(&self, code: u32) {
        let _ = self
            .code
            .compare_exchange(0, code, Ordering::AcqRel, Ordering::Acquire);
    }

    /// The code, if one was set.
    pub fn get(&self) -> Option<u32> {
        match self.code.load(Ordering::Acquire) {
            0 => None,
            code => Some(code),
        }
    }
}

/// What a read of the body found.
pub(super) enum Item {
    Data(Bytes),
    Trailers(Vec<u8>),
    /// A DATA frame that takes the body over its length: nothing of its payload was read.
    Over,
    End,
}

pub(super) type Step = Result<Item, Failure>;

/// The stream of the request with the state of its frames, after its HEADERS frame.
///
/// A request that is answered before its body is read to its end, or that is given up, stops what the client still
/// sends when its reader is dropped (RFC 9114, section 4.1: `H3_NO_ERROR`), or the stream would count against
/// `max_streams` until the client is done with it.
pub struct Reader {
    recv: BufReader<RecvStream>,
    frames: Frames,
    piece: Vec<u8>,
    /// What the head of the request declared of the length of the body, less the DATA frames that were taken; none if
    /// it declared none.
    left: Option<u64>,
    /// The stream was read to its end, or was stopped.
    ended: bool,
    /// What follows the last bytes of the body, which was read before they were handed over (`look`).
    ahead: Option<Item>,
}

impl Reader {
    /// The reader of `recv`, whose body is `length` bytes if the head of the request says so.
    pub fn new(recv: BufReader<RecvStream>, frames: Frames, length: Option<u64>) -> Reader {
        Reader {
            recv,
            frames,
            piece: Vec::new(),
            left: length,
            ended: false,
            ahead: None,
        }
    }

    /// What the client still sends is stopped with `code`, and the reader has nothing more to stop when it is dropped.
    fn stop(&mut self, code: u32) {
        let _ = self.recv.get_mut().stop(VarInt::from_u32(code));
        self.ended = true;
    }

    /// The frame that comes after the DATA frame whose last bytes were read, when the body has run to its length. The
    /// DATA frames with no payload are passed over. A DATA frame with a payload is `Over`, and none of it is read.
    async fn look(&mut self) -> Step {
        loop {
            match self.frames.next(&mut self.recv).await? {
                Some(H3Frame::Data(0)) => {}
                Some(H3Frame::Data(_)) => return Ok(Item::Over),
                Some(H3Frame::Trailers(section)) => return Ok(Item::Trailers(section)),
                None => {
                    self.ended = true;
                    return Ok(Item::End);
                }
                Some(_) => return Err(Failure::Unexpected),
            }
        }
    }

    /// The next piece of the body, taking the reader with it: the future that it makes owns what it reads.
    pub(super) async fn step(mut self) -> (Reader, Step) {
        let item = loop {
            if let Some(item) = self.ahead.take() {
                break Ok(item);
            }
            if self.piece.is_empty() {
                self.piece.resize(PIECE, 0);
            }
            match self.frames.read_data(&mut self.recv, &mut self.piece).await {
                Ok(0) => {}
                Ok(len) => {
                    let data = Bytes::copy_from_slice(&self.piece[..len]);
                    // These are the last bytes of the body, if it has its length: what follows them is read first.
                    if self.left == Some(0) && self.frames.data_left() == 0 {
                        match self.look().await {
                            Ok(Item::Over) => break Ok(Item::Over),
                            Ok(next) => self.ahead = Some(next),
                            Err(failure) => break Err(failure),
                        }
                    }
                    break Ok(Item::Data(data));
                }
                Err(failure) => break Err(failure),
            }
            match self.frames.next(&mut self.recv).await {
                Ok(Some(H3Frame::Data(length))) => {
                    if let Some(left) = &mut self.left {
                        match left.checked_sub(length) {
                            Some(rest) => *left = rest,
                            None => break Ok(Item::Over),
                        }
                    }
                }
                Ok(Some(H3Frame::Trailers(section))) => break Ok(Item::Trailers(section)),
                Ok(None) => {
                    self.ended = true;
                    break Ok(Item::End);
                }
                // The frames of a request stream that the first one does not give are the ones of its control.
                Ok(Some(_)) => break Err(Failure::Unexpected),
                Err(failure) => break Err(failure),
            }
        };
        (self, item)
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        if !self.ended {
            self.stop(H3_NO_ERROR);
        }
    }
}

type Reading = Pin<Box<dyn Future<Output = (Reader, Step)> + Send>>;

enum State {
    /// Nothing is being read.
    Idle(Reader),
    /// A read that the frame of the caller was dropped from, or is waiting for.
    Reading(Reading),
    Done,
}

/// The body of a request of a stream of HTTP/3.
pub(in crate::gateway::inbound) struct H3Body {
    state: State,
    /// How large the trailer section may be.
    limit: usize,
    fault: Arc<Fault>,
}

impl H3Body {
    /// The body that `reader` reads, whose trailer section is `limit` bytes at most. `ended` is true when the stream
    /// ended with its head: there is no body. A fault of the connection that the body finds is set in `fault`.
    pub fn new(mut reader: Reader, ended: bool, limit: usize, fault: Arc<Fault>) -> H3Body {
        H3Body {
            state: if ended {
                reader.ended = true;
                State::Done
            } else {
                State::Idle(reader)
            },
            limit,
            fault,
        }
    }

    /// The body of a request that has nothing to read from its stream: the stream is that of a tunnel (see `stream`).
    pub fn none() -> H3Body {
        H3Body {
            state: State::Done,
            limit: 0,
            fault: Arc::default(),
        }
    }

    /// The body failed with `failure`: the reader is told what the failure means for the client.
    fn failed(&mut self, failure: Failure) -> BodyError {
        self.state = State::Done;
        if let Some(code) = failure.connection_code() {
            self.fault.set(code);
            return BodyError::Gone;
        }
        match failure {
            Failure::TooLarge => BodyError::Malformed,
            Failure::Incomplete | Failure::Reset | Failure::Lost => BodyError::Gone,
            // The others are faults of the connection, which `connection_code` has.
            Failure::Unexpected
            | Failure::Layout
            | Failure::Settings
            | Failure::MissingSettings
            | Failure::Excessive => BodyError::Gone,
        }
    }

    /// The fields of the trailer section `section`.
    fn trailers(&mut self, section: &[u8]) -> Result<HeaderMap, BodyError> {
        let mut fields = HeaderMap::new();
        let decoded = qpack::decode(section, self.limit, |name, value| {
            let (name, value) = header(name, value).map_err(|_| ())?;
            fields.append(name, value);
            Ok(())
        });
        match decoded {
            Ok(()) => Ok(fields),
            Err(Decoded::Invalid) => {
                self.fault.set(QPACK_DECOMPRESSION_FAILED);
                Err(BodyError::Gone)
            }
            Err(Decoded::TooLarge | Decoded::Refused(())) => Err(BodyError::Malformed),
        }
    }
}

impl Body for H3Body {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                State::Idle(_) => {
                    let State::Idle(reader) = mem::replace(&mut this.state, State::Done) else {
                        return Poll::Ready(None);
                    };
                    this.state = State::Reading(Box::pin(reader.step()));
                }
                State::Reading(reading) => {
                    let (mut reader, step) = match reading.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(done) => done,
                    };
                    return match step {
                        Ok(Item::Data(bytes)) => {
                            this.state = State::Idle(reader);
                            Poll::Ready(Some(Ok(Frame::data(bytes))))
                        }
                        Ok(Item::Trailers(section)) => {
                            this.state = State::Done;
                            Poll::Ready(Some(this.trailers(&section).map(Frame::trailers)))
                        }
                        Ok(Item::Over) => {
                            // A body that is malformed (RFC 9114, section 4.1.2): the stream is stopped as it is for a
                            // request whose head is.
                            reader.stop(H3_MESSAGE_ERROR);
                            this.state = State::Done;
                            Poll::Ready(Some(Err(BodyError::Malformed)))
                        }
                        Ok(Item::End) => {
                            this.state = State::Done;
                            Poll::Ready(None)
                        }
                        Err(failure) => Poll::Ready(Some(Err(this.failed(failure)))),
                    };
                }
                State::Done => return Poll::Ready(None),
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self.state, State::Done)
    }
}
