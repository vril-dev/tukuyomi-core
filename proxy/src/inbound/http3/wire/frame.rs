//! The frames of HTTP/3 (RFC 9114, section 7), read from a stream of QUIC and written.
//!
//! `Frames` reads the frames of one stream that a client sends, one at a time, and not a byte after the one it was
//! asked for. A frame has a head, its type and its length as two variable-length integers (RFC 9000, section 16),
//! and the payload that the length counts. The length is compared with the limit of the type of the frame before the
//! first byte of the payload is read, and nothing is allocated by what the client says: a payload is read into a
//! buffer that grows with the bytes that came. The limits are
//!
//! - HEADERS: the `max_header_list` that the caller passes (the encoded field section is not longer than the list it
//!   decodes to may be);
//! - SETTINGS: 256 bytes, and GOAWAY, CANCEL_PUSH and MAX_PUSH_ID: 8 bytes, which holds the one integer that each has;
//! - the frames of a type that is not known, which are read and thrown away (RFC 9114, section 9). On a request
//!   stream, all of them together, their heads included, may not come to more than `max_header_list`, and the DATA
//!   frames with no payload are counted with them (they carry nothing either, and a stream of them would be read for
//!   as long as the client sends). On the control stream each is no more than that, and the number of them is bounded
//!   by a `Credit`;
//! - DATA: none. Its payload is handed over in the pieces that the caller asks for (`Frames::read_data`).
//!
//! The order of the frames is that of RFC 9114. On a request stream (`Stream::Request`): a HEADERS frame first, then
//! DATA frames, then at most one more HEADERS frame (the trailer section), then nothing but frames of unknown types,
//! which may come anywhere. On the control stream (`Stream::Control`): a SETTINGS frame first, once, and then GOAWAY,
//! CANCEL_PUSH and MAX_PUSH_ID. A frame of a known type that does not belong on the stream, and the types that HTTP/2
//! had and HTTP/3 reserves, are refused.
//!
//! What a frame means (whether a GOAWAY or a CANCEL_PUSH may be sent at all, what the end of the control stream is) is
//! left to the caller. The time that a frame has is the caller's too: a read that is cancelled leaves the stream
//! unusable, and so does any `Failure`. The control stream does not end without a fault: `Ok(None)` from it is the loss
//! of a stream that the connection cannot do without (`H3_CLOSED_CRITICAL_STREAM`).

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::io::{AsyncRead, AsyncReadExt};

use super::code::{
    H3_EXCESSIVE_LOAD, H3_FRAME_ERROR, H3_FRAME_UNEXPECTED, H3_MISSING_SETTINGS, H3_SETTINGS_ERROR,
};

/// The types of the frames (RFC 9114, section 7.2).
pub const DATA: u64 = 0x00;
pub const HEADERS: u64 = 0x01;
const CANCEL_PUSH: u64 = 0x03;
pub const SETTINGS: u64 = 0x04;
const PUSH_PROMISE: u64 = 0x05;
const GOAWAY: u64 = 0x07;
const MAX_PUSH_ID: u64 = 0x0d;
/// The types that HTTP/2 had (PRIORITY, PING, WINDOW_UPDATE, CONTINUATION) and that HTTP/3 reserves (section 11.2.1).
const HTTP2_TYPES: [u64; 4] = [0x02, 0x06, 0x08, 0x09];

/// The identifiers of the settings (RFC 9114, section 7.2.4.1, and RFC 9204, section 5).
const QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const QPACK_BLOCKED_STREAMS: u64 = 0x07;
const ENABLE_CONNECT_PROTOCOL: u64 = 0x08;

/// The most bytes of the payload of a SETTINGS frame.
const SETTINGS_MAX: u64 = 256;
/// The most bytes of the payload of a GOAWAY, a CANCEL_PUSH or a MAX_PUSH_ID frame: one integer of 8 bytes.
const ID_MAX: u64 = 8;
/// The bytes that a variable-length integer has at most.
const VARINT_MAX_BYTES: usize = 8;
/// The pieces in which the payload of a frame of an unknown type is read.
const SKIP_PIECE: usize = 512;

/// How many frames of unknown types the control stream may have at the start. A stream that sends nothing but such
/// frames comes to the end of them soon.
pub const CREDIT_START: u32 = 64;
/// How many more frames of unknown types it may have for each request that has been read: a client that sends
/// requests, and a priority update with each, does not come to the end of them.
pub const CREDIT_PER_REQUEST: u32 = 4;
/// The most frames of unknown types that it may have still to take, whatever the requests gave.
pub const CREDIT_MAX: u32 = 256;

/// The frames of unknown types that the control stream of a connection may still have (see `CREDIT_START`).
pub struct Credit {
    left: AtomicU32,
}

impl Credit {
    pub fn new() -> Credit {
        Credit {
            left: AtomicU32::new(CREDIT_START),
        }
    }

    /// One frame is read. False if there is no more credit.
    fn take(&self) -> bool {
        self.left
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                left.checked_sub(1)
            })
            .is_ok()
    }

    /// A request has been read.
    pub fn give(&self) {
        let _ = self
            .left
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                Some(left.saturating_add(CREDIT_PER_REQUEST).min(CREDIT_MAX))
            });
    }
}

impl Default for Credit {
    fn default() -> Credit {
        Credit::new()
    }
}

/// Why a frame was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// A frame that is out of order or on the wrong stream, or of a type that HTTP/3 reserves (`H3_FRAME_UNEXPECTED`).
    Unexpected,
    /// A payload that is not exactly the fields of its frame, or a stream that ended inside a frame (`H3_FRAME_ERROR`).
    Layout,
    /// A setting that is repeated or reserved (`H3_SETTINGS_ERROR`).
    Settings,
    /// The control stream does not begin with SETTINGS (`H3_MISSING_SETTINGS`).
    MissingSettings,
    /// A SETTINGS frame over its limit, or the frames of unknown types over theirs (`H3_EXCESSIVE_LOAD`).
    Excessive,
    /// The length of a HEADERS frame is over `max_header_list`. Nothing of its payload was read. This is a fault of
    /// the request, not of the connection.
    TooLarge,
    /// A request stream ended before its first frame (`H3_REQUEST_INCOMPLETE`, of the stream).
    Incomplete,
    /// The client reset the stream.
    Reset,
    /// The stream could not be read for another reason: the connection is lost.
    Lost,
}

impl Failure {
    /// The code that the connection is closed with, if the failure is one of the connection. The others are of the
    /// stream.
    pub fn connection_code(self) -> Option<u32> {
        match self {
            Failure::Unexpected => Some(H3_FRAME_UNEXPECTED),
            Failure::Layout => Some(H3_FRAME_ERROR),
            Failure::Settings => Some(H3_SETTINGS_ERROR),
            Failure::MissingSettings => Some(H3_MISSING_SETTINGS),
            Failure::Excessive => Some(H3_EXCESSIVE_LOAD),
            Failure::TooLarge | Failure::Incomplete | Failure::Reset | Failure::Lost => None,
        }
    }
}

/// What a failed read of the stream is: the client reset it, or the connection is gone.
fn lost(e: &io::Error) -> Failure {
    if e.kind() == io::ErrorKind::ConnectionReset {
        Failure::Reset
    } else {
        Failure::Lost
    }
}

/// What a failed read of what must be there is: the stream ended, or `lost`.
fn short(e: &io::Error) -> Failure {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        Failure::Layout
    } else {
        lost(e)
    }
}

/// The stream that frames are read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    /// A bidirectional stream that the client opened for a request.
    Request,
    /// The unidirectional stream of type 0 that the client opened for its settings.
    Control,
}

/// Where a stream is in its order of frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    /// No frame of the stream has come that counts: a request has no HEADERS, a control stream has no SETTINGS.
    Start,
    /// The HEADERS of a request have come, or the SETTINGS of the control stream.
    Open,
    /// The trailer section of a request has come.
    Done,
}

/// A frame whose payload was read (the payload of DATA is read with `Frames::read_data`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// The HEADERS frame that begins a request: its encoded field section.
    Headers(Vec<u8>),
    /// The HEADERS frame that follows the body: its encoded field section.
    Trailers(Vec<u8>),
    /// A DATA frame, with the length of its payload, none of which was read.
    Data(u64),
    /// The SETTINGS frame of the control stream. Nothing of what it says is used: the proxy has no dynamic table to
    /// size, and the size of the field sections that it sends is not held to what the client accepts.
    Settings,
    /// CANCEL_PUSH, GOAWAY and MAX_PUSH_ID, each with the one integer it carries.
    CancelPush(u64),
    Goaway(u64),
    MaxPushId(u64),
}

/// What a frame of a known type is for here, found from its type.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Headers,
    Trailers,
    Data,
    Settings,
    CancelPush,
    Goaway,
    MaxPushId,
    Unknown,
}

/// The frames of one stream. See the module documentation.
pub struct Frames {
    stream: Stream,
    order: Order,
    max_header_list: u64,
    /// The bytes of the frames of unknown types that were thrown away (a request stream).
    skipped: u64,
    /// The frames of unknown types that the control stream may still have.
    credit: Option<Arc<Credit>>,
    /// The bytes of the payload of the DATA frame that is being read, that are not read yet.
    data_left: u64,
}

impl Frames {
    /// The frames of `stream`, with `max_header_list` bytes for an encoded field section and for the frames of unknown
    /// types.
    pub fn new(stream: Stream, max_header_list: usize) -> Frames {
        Frames {
            stream,
            order: Order::Start,
            max_header_list: u64::try_from(max_header_list).unwrap_or(u64::MAX),
            skipped: 0,
            credit: None,
            data_left: 0,
        }
    }

    /// The frames of unknown types are counted with `credit`, not by their bytes.
    pub fn with_credit(self, credit: Arc<Credit>) -> Frames {
        Frames {
            credit: Some(credit),
            ..self
        }
    }

    /// The next frame, or `None` if `stream` ended just after a frame. A DATA frame whose payload is not read to its
    /// end (`read_data`) has to be read to its end first: asking sooner is `Unexpected`.
    pub async fn next<R>(&mut self, stream: &mut R) -> Result<Option<Frame>, Failure>
    where
        R: AsyncRead + Unpin,
    {
        if self.data_left > 0 {
            return Err(Failure::Unexpected);
        }
        loop {
            let Some((frame_type, length, head_len)) = read_head(stream).await? else {
                return match (self.stream, self.order) {
                    (Stream::Request, Order::Start) => Err(Failure::Incomplete),
                    _ => Ok(None),
                };
            };
            match self.kind(frame_type)? {
                Kind::Headers | Kind::Trailers if length > self.max_header_list => {
                    return Err(Failure::TooLarge);
                }
                Kind::Headers => {
                    let payload = read_payload(stream, length).await?;
                    self.order = Order::Open;
                    return Ok(Some(Frame::Headers(payload)));
                }
                Kind::Trailers => {
                    let payload = read_payload(stream, length).await?;
                    self.order = Order::Done;
                    return Ok(Some(Frame::Trailers(payload)));
                }
                Kind::Data => {
                    // A DATA frame with no payload carries nothing, as a frame of a type that is not known does not:
                    // it is counted with them, so that a stream that sends nothing else comes to the end of it.
                    if length == 0 {
                        self.allow_unknown(head_len, length)?;
                    }
                    self.data_left = length;
                    return Ok(Some(Frame::Data(length)));
                }
                Kind::Settings => {
                    if length > SETTINGS_MAX {
                        return Err(Failure::Excessive);
                    }
                    let payload = read_payload(stream, length).await?;
                    check_settings(&payload)?;
                    self.order = Order::Open;
                    return Ok(Some(Frame::Settings));
                }
                Kind::CancelPush | Kind::Goaway | Kind::MaxPushId => {
                    if length > ID_MAX {
                        return Err(Failure::Layout);
                    }
                    let payload = read_payload(stream, length).await?;
                    // The integer is the whole payload.
                    let (id, rest) = take_varint(&payload).ok_or(Failure::Layout)?;
                    if !rest.is_empty() {
                        return Err(Failure::Layout);
                    }
                    return Ok(Some(match frame_type {
                        CANCEL_PUSH => Frame::CancelPush(id),
                        GOAWAY => Frame::Goaway(id),
                        _ => Frame::MaxPushId(id),
                    }));
                }
                Kind::Unknown => {
                    self.allow_unknown(head_len, length)?;
                    skip(stream, length).await?;
                }
            }
        }
    }

    /// Whether a frame with this head and payload that carries nothing (a frame of an unknown type, or a DATA frame
    /// with no payload) may be thrown away.
    fn allow_unknown(&mut self, head_len: u64, length: u64) -> Result<(), Failure> {
        // The head counts too, so that frames with no payload end somewhere.
        let size = head_len.saturating_add(length);
        match &self.credit {
            Some(credit) => {
                if size > self.max_header_list || !credit.take() {
                    return Err(Failure::Excessive);
                }
            }
            None => {
                let total = self.skipped.saturating_add(size);
                if total > self.max_header_list {
                    return Err(Failure::Excessive);
                }
                self.skipped = total;
            }
        }
        Ok(())
    }

    /// Reads into `buf` from the payload of the DATA frame that `next` gave, at most what is left of it. It gives the
    /// bytes read, and 0 when the payload is all read (or `buf` is empty).
    pub async fn read_data<R>(&mut self, stream: &mut R, buf: &mut [u8]) -> Result<usize, Failure>
    where
        R: AsyncRead + Unpin,
    {
        let want = usize::try_from(self.data_left).map_or(buf.len(), |left| left.min(buf.len()));
        if want == 0 {
            return Ok(0);
        }
        let got = stream.read(&mut buf[..want]).await.map_err(|e| lost(&e))?;
        if got == 0 {
            return Err(Failure::Layout);
        }
        self.data_left = self
            .data_left
            .saturating_sub(u64::try_from(got).unwrap_or(u64::MAX));
        Ok(got)
    }

    /// The bytes of the payload of the DATA frame that `next` gave, that `read_data` has not read.
    pub fn data_left(&self) -> u64 {
        self.data_left
    }

    /// What a frame of type `frame_type` is on this stream, as far as its order goes, or why it is not allowed.
    fn kind(&self, frame_type: u64) -> Result<Kind, Failure> {
        if HTTP2_TYPES.contains(&frame_type) {
            return Err(Failure::Unexpected);
        }
        match (self.stream, self.order, frame_type) {
            (Stream::Request, Order::Start, HEADERS) => Ok(Kind::Headers),
            (Stream::Request, Order::Open, HEADERS) => Ok(Kind::Trailers),
            (Stream::Request, Order::Open, DATA) => Ok(Kind::Data),
            (Stream::Control, Order::Start, SETTINGS) => Ok(Kind::Settings),
            // Whatever else the control stream begins with (section 6.2.1: SETTINGS has to be first).
            (Stream::Control, Order::Start, _) => Err(Failure::MissingSettings),
            (Stream::Control, Order::Open, CANCEL_PUSH) => Ok(Kind::CancelPush),
            (Stream::Control, Order::Open, GOAWAY) => Ok(Kind::Goaway),
            (Stream::Control, Order::Open, MAX_PUSH_ID) => Ok(Kind::MaxPushId),
            // A known type in a place that it does not belong to.
            (
                _,
                _,
                DATA | HEADERS | CANCEL_PUSH | SETTINGS | PUSH_PROMISE | GOAWAY | MAX_PUSH_ID,
            ) => Err(Failure::Unexpected),
            _ => Ok(Kind::Unknown),
        }
    }
}

/// The type and the length of the next frame, and the bytes of both. `None` is a stream that ended before the first
/// byte of the type.
async fn read_head<R>(stream: &mut R) -> Result<Option<(u64, u64, u64)>, Failure>
where
    R: AsyncRead + Unpin,
{
    let Some((frame_type, type_len)) = read_varint(stream).await? else {
        return Ok(None);
    };
    let (length, length_len) = read_varint(stream).await?.ok_or(Failure::Layout)?;
    Ok(Some((frame_type, length, type_len + length_len)))
}

/// A variable-length integer, and its bytes. `None` is a stream that ended before its first byte.
pub async fn read_varint<R>(stream: &mut R) -> Result<Option<(u64, u64)>, Failure>
where
    R: AsyncRead + Unpin,
{
    let mut bytes = [0u8; VARINT_MAX_BYTES];
    match stream.read(&mut bytes[..1]).await {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(e) => return Err(lost(&e)),
    }
    // The two high bits of the first byte are the base-2 logarithm of the length.
    let len = 1usize << (bytes[0] >> 6);
    stream
        .read_exact(&mut bytes[1..len])
        .await
        .map_err(|e| short(&e))?;
    let (value, _) = take_varint(&bytes[..len]).ok_or(Failure::Layout)?;
    Ok(Some((value, u64::try_from(len).unwrap_or(u64::MAX))))
}

/// The variable-length integer that `bytes` opens with, and what follows it. `None` is bytes that end inside it.
fn take_varint(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let (&first, rest) = bytes.split_first()?;
    let (tail, rest) = rest.split_at_checked((1usize << (first >> 6)) - 1)?;
    let value = tail.iter().fold(u64::from(first & 0x3f), |value, &byte| {
        (value << 8) | u64::from(byte)
    });
    Some((value, rest))
}

/// The `length` bytes of a payload, whose length was compared with its limit. The buffer grows with the bytes that
/// come, so a length that is not kept costs nothing.
async fn read_payload<R>(stream: &mut R, length: u64) -> Result<Vec<u8>, Failure>
where
    R: AsyncRead + Unpin,
{
    let mut payload = Vec::new();
    stream
        .take(length)
        .read_to_end(&mut payload)
        .await
        .map_err(|e| lost(&e))?;
    if u64::try_from(payload.len()) == Ok(length) {
        Ok(payload)
    } else {
        Err(Failure::Layout)
    }
}

/// Reads `left` bytes and throws them away, in pieces of a fixed size.
async fn skip<R>(stream: &mut R, mut left: u64) -> Result<(), Failure>
where
    R: AsyncRead + Unpin,
{
    let mut piece = [0u8; SKIP_PIECE];
    while left > 0 {
        let want = usize::try_from(left).map_or(SKIP_PIECE, |left| left.min(SKIP_PIECE));
        let got = stream
            .read(&mut piece[..want])
            .await
            .map_err(|e| lost(&e))?;
        if got == 0 {
            return Err(Failure::Layout);
        }
        left = left.saturating_sub(u64::try_from(got).unwrap_or(u64::MAX));
    }
    Ok(())
}

/// Whether the payload of a SETTINGS frame is pairs of an identifier and a value, to its last byte, with no identifier
/// twice and none that HTTP/3 reserves. The settings that are not known are ignored, as RFC 9114 asks (section 7.2.4).
fn check_settings(payload: &[u8]) -> Result<(), Failure> {
    let mut seen = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let (id, after) = take_varint(rest).ok_or(Failure::Layout)?;
        let (_, after) = take_varint(after).ok_or(Failure::Layout)?;
        rest = after;
        // The identifiers that HTTP/2 had and HTTP/3 reserves (section 11.2.2), and one that comes twice.
        if matches!(id, 0x00 | 0x02..=0x05) || seen.contains(&id) {
            return Err(Failure::Settings);
        }
        seen.push(id);
    }
    Ok(())
}

/// Adds the variable-length integer `value` (at most 2^62 - 1) to `out`, in the shortest form.
pub fn write_varint(out: &mut Vec<u8>, value: u64) {
    let bytes = value.to_be_bytes();
    match value {
        0..=0x3f => out.push(bytes[7]),
        0x40..=0x3fff => out.extend_from_slice(&[bytes[6] | 0x40, bytes[7]]),
        0x4000..=0x3fff_ffff => {
            out.push(bytes[4] | 0x80);
            out.extend_from_slice(&bytes[5..]);
        }
        _ => {
            out.push(bytes[0] | 0xc0);
            out.extend_from_slice(&bytes[1..]);
        }
    }
}

/// The head of a frame of type `frame_type` whose payload is `length` bytes.
pub fn write_head(out: &mut Vec<u8>, frame_type: u64, length: usize) {
    write_varint(out, frame_type);
    write_varint(out, u64::try_from(length).unwrap_or(u64::MAX));
}

/// The GOAWAY frame that tells the client that the request streams from `id` on are not processed (RFC 9114, section
/// 5.2).
pub fn goaway(id: u64) -> Vec<u8> {
    let mut payload = Vec::new();
    write_varint(&mut payload, id);
    let mut out = Vec::new();
    write_head(&mut out, GOAWAY, payload.len());
    out.extend_from_slice(&payload);
    out
}

/// What the proxy sends as the start of its control stream: the type of the stream, and a SETTINGS frame with the size
/// of a field section that it accepts (`max_header_list`), a dynamic table of no size of QPACK, the setting that tells
/// the client that it takes an extended CONNECT (RFC 9220), and a setting that is reserved to be ignored
/// (`reserved`, a number that picks one of them; section 7.2.4.1).
pub fn control_start(max_header_list: usize, reserved: u64) -> Vec<u8> {
    let mut settings = Vec::new();
    for (id, value) in [
        (QPACK_MAX_TABLE_CAPACITY, 0),
        (QPACK_BLOCKED_STREAMS, 0),
        (
            MAX_FIELD_SECTION_SIZE,
            u64::try_from(max_header_list).unwrap_or(u64::MAX),
        ),
        (ENABLE_CONNECT_PROTOCOL, 1),
    ] {
        write_varint(&mut settings, id);
        write_varint(&mut settings, value);
    }
    // 0x1f * N + 0x21 for the N that `reserved` picks (it is under 2^32, so the identifier is under 2^62).
    write_varint(&mut settings, 0x1f * (reserved & 0xffff_ffff) + 0x21);
    write_varint(&mut settings, 0);
    // The type of the control stream, 0.
    let mut out = vec![0x00];
    write_head(&mut out, SETTINGS, settings.len());
    out.extend_from_slice(&settings);
    out
}

#[cfg(test)]
mod tests;
