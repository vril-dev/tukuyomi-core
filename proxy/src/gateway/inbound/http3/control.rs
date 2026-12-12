//! The streams of a connection of HTTP/3 that carry no request: the control stream that the proxy opens, and the
//! unidirectional streams that the client opens (RFC 9114, section 6.2; RFC 9204, section 4.2).
//!
//! The proxy opens its control stream when the connection begins and does not wait for the client: the type of the
//! stream, and a SETTINGS frame that says the size of a field section that it accepts, that its dynamic table of QPACK
//! has no size and holds no stream back, that it takes an extended CONNECT (RFC 9220), and one setting that is
//! reserved to be ignored. It opens no other stream: with no dynamic table the streams of QPACK would carry nothing.
//! When the connection is wound down while a request is open, one GOAWAY frame is written to it, with the id that the
//! connection decided on (see `drive`), and the connection is told when that is done; a frame that cannot be written
//! is no fault, for the connection is on its way out. Both ends of a stream that the connection cannot do without are
//! kept for as long as the connection lives, for the one that closes is a fault.
//!
//! A unidirectional stream of the client begins with a number that says what it is, which has `head_read` to come. A
//! stream that is too late, or ends or is reset before it, is stopped, as is one of a type that is not known or is
//! reserved (they are to be ignored, and are not a fault of the connection). Three types are taken, once each:
//! - The control stream of the client: its first frame is SETTINGS (any request that comes before it is served all the
//!   same), and after it GOAWAY, MAX_PUSH_ID and CANCEL_PUSH. The proxy sends no push, so the client may not cancel one
//!   or allow more than it did, and a GOAWAY may not name a push that a previous one did not. The frames of types that
//!   are not known are counted by a `Credit` that the requests give more to. The stream may not end.
//! - The encoder stream of QPACK: it may say that the dynamic table has no size, which a client does when it learns
//!   that, and nothing else. It may not end.
//! - The decoder stream of QPACK: it may say that the client gave up a stream. It may not end.
//!
//! A client may not open a stream for a push (section 6.2.2), nor a second stream of a type that is taken. The fault
//! that a stream finds is the code that the connection is closed with (it is the result of the task).

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::Poll;

use quinn::{Connection, ReadError, RecvStream, VarInt};
use tokio::io::BufReader;
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;

use super::stream::Link;
use super::wire::code::{
    H3_CLOSED_CRITICAL_STREAM, H3_FRAME_UNEXPECTED, H3_ID_ERROR, H3_STREAM_CREATION_ERROR,
    QPACK_DECODER_STREAM_ERROR, QPACK_ENCODER_STREAM_ERROR,
};
use super::wire::frame::{Credit, Failure, Frame, Frames, Stream, goaway, read_varint};
use super::wire::qpack::{Cancellations, is_empty_table};

/// The types of the streams of the client (RFC 9114, section 6.2; RFC 9204, section 4.2).
const CONTROL: u64 = 0x00;
const PUSH: u64 = 0x01;
const ENCODER: u64 = 0x02;
const DECODER: u64 = 0x03;

/// The bytes that a read of the control stream of the client takes at once.
const CONTROL_BUFFER: usize = 512;
/// The bytes that a read of a stream of QPACK of the client takes at once. A client may send what these streams allow
/// (the byte `0x20` on its encoder stream) for as long as it likes, so a read takes enough that the cost of a read is
/// not paid for a few bytes.
const QPACK_BUFFER: usize = 4096;

/// The streams of the client that were taken: a bit for each type.
#[derive(Default)]
pub struct Taken {
    bits: AtomicU8,
}

impl Taken {
    /// The stream of the type `kind` is the first of its type.
    fn first(&self, kind: u64) -> bool {
        let bit = 1u8 << kind;
        self.bits.fetch_or(bit, Ordering::AcqRel) & bit == 0
    }
}

/// Opens the control stream of the proxy and writes `start` to it, then keeps it for as long as the connection lives.
/// If `told` gets a value before the connection ends, the GOAWAY frame with it is written, and `written` is sent when
/// that is done (it is dropped with the task if there is no frame). There is no fault that it finds: the connection
/// that is lost loses it.
pub async fn open(
    connection: Connection,
    start: Vec<u8>,
    mut told: watch::Receiver<Option<u64>>,
    written: oneshot::Sender<()>,
) -> Option<u32> {
    let mut send = connection.open_uni().await.ok()?;
    send.write_all(&start).await.ok()?;
    let id = {
        let mut ended = pin!(connection.closed());
        let mut value = pin!(told.wait_for(Option::is_some));
        poll_fn(|cx| {
            if ended.as_mut().poll(cx).is_ready() {
                return Poll::Ready(None);
            }
            value
                .as_mut()
                .poll(cx)
                .map(|value| value.ok().and_then(|id| *id))
        })
        .await
    };
    if let Some(id) = id {
        let _ = send.write_all(&goaway(id)).await;
        let _ = written.send(());
    }
    connection.closed().await;
    drop(send);
    None
}

/// The task of a unidirectional stream that the client opened: the code that the connection is to be closed with, if
/// the stream is a fault of it.
pub async fn serve(link: Arc<Link>, mut recv: RecvStream) -> Option<u32> {
    let head_read = link.session.ctx.setup.cfg.head_read;
    let kind = match timeout(head_read, read_varint(&mut recv)).await {
        Ok(Ok(Some((kind, _)))) => kind,
        _ => {
            let _ = recv.stop(VarInt::from_u32(H3_STREAM_CREATION_ERROR));
            return None;
        }
    };
    // A second stream of a type that is taken is a fault.
    if matches!(kind, CONTROL | ENCODER | DECODER) && !link.taken.first(kind) {
        return Some(H3_STREAM_CREATION_ERROR);
    }
    match kind {
        CONTROL => client_control(recv, link.credit.clone(), link.max_header_list).await,
        ENCODER => qpack(recv, is_empty_table, QPACK_ENCODER_STREAM_ERROR).await,
        DECODER => {
            let mut cancellations = Cancellations::new();
            qpack(
                recv,
                move |bytes| cancellations.accepts(bytes),
                QPACK_DECODER_STREAM_ERROR,
            )
            .await
        }
        PUSH => Some(H3_STREAM_CREATION_ERROR),
        _ => {
            let _ = recv.stop(VarInt::from_u32(H3_STREAM_CREATION_ERROR));
            None
        }
    }
}

/// What the end of a read of a stream that may not end means: the client reset it, or the connection is lost.
fn critical(failure: Failure) -> Option<u32> {
    match failure {
        Failure::Lost => None,
        Failure::Reset | Failure::Incomplete | Failure::TooLarge => Some(H3_CLOSED_CRITICAL_STREAM),
        other => other.connection_code(),
    }
}

/// The control stream of the client, after its type.
async fn client_control(
    recv: RecvStream,
    credit: Arc<Credit>,
    max_header_list: usize,
) -> Option<u32> {
    let mut recv = BufReader::with_capacity(CONTROL_BUFFER, recv);
    let mut frames = Frames::new(Stream::Control, max_header_list).with_credit(credit);
    // The last GOAWAY and the last MAX_PUSH_ID, with the number of the push that they have.
    let (mut goaway, mut allowed): (Option<u64>, Option<u64>) = (None, None);
    loop {
        match frames.next(&mut recv).await {
            Ok(Some(Frame::Settings)) => {}
            Ok(Some(Frame::Goaway(id))) => {
                if goaway.is_some_and(|last| id > last) {
                    return Some(H3_ID_ERROR);
                }
                goaway = Some(id);
            }
            Ok(Some(Frame::MaxPushId(id))) => {
                if allowed.is_some_and(|last| id < last) {
                    return Some(H3_ID_ERROR);
                }
                allowed = Some(id);
            }
            // No push was promised, so there is none to cancel.
            Ok(Some(Frame::CancelPush(_))) => return Some(H3_ID_ERROR),
            // The frames of a request do not come on the control stream, and `Frames` does not give them.
            Ok(Some(_)) => return Some(H3_FRAME_UNEXPECTED),
            Ok(None) => return Some(H3_CLOSED_CRITICAL_STREAM),
            Err(failure) => return critical(failure),
        }
    }
}

/// A stream of QPACK of the client, after its type: `accepts` says whether the bytes that came are what it may say.
async fn qpack<A>(mut recv: RecvStream, mut accepts: A, fault: u32) -> Option<u32>
where
    A: FnMut(&[u8]) -> bool,
{
    // The buffer is on the heap, and there are two of them at most for a connection (see `Taken`): the tasks of the
    // streams that are not QPACK do not carry its size.
    let mut buf = vec![0u8; QPACK_BUFFER];
    loop {
        match recv.read(&mut buf).await {
            Ok(Some(len)) => {
                if !accepts(&buf[..len]) {
                    return Some(fault);
                }
            }
            Ok(None) | Err(ReadError::Reset(_)) => return Some(H3_CLOSED_CRITICAL_STREAM),
            Err(_) => return None,
        }
    }
}
