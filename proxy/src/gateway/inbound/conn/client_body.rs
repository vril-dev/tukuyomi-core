//! The body of a request as `conn` and `upload` read it.
//!
//! Where a read of the body of a request of HTTP/1.1 or HTTP/2 fails, the failure is told apart right away, here: the
//! connection has read the most bytes it may (`Wire`), the peer went away (`Gone`), or the body is not valid
//! (`Malformed`). The body of a request of HTTP/3 tells them apart where it is read (see `http3::body`). What each of
//! them means for the client is left to `conn` and `upload`, which do not look at the connection for it.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;

use crate::inbound::http3::H3Body;
use crate::inbound::transport::io::Gauge;

/// Why a read of the body of a request failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::gateway::inbound) enum BodyError {
    /// The client's connection has read the most bytes it may.
    Wire,
    /// The client went away.
    Gone,
    /// The body is not valid.
    Malformed,
}

/// The body of a request: what the client's connection delivers of it.
pub(in crate::gateway::inbound) enum ClientBody {
    /// The body that hyper makes of the connection that carries it. `gauge` is the gauge of that connection: it tells
    /// whether the connection has read the most bytes it may.
    Hyper { body: Incoming, gauge: Gauge },
    /// The body that the stream of a request of HTTP/3 carries.
    Http3(H3Body),
}

impl ClientBody {
    /// The body that hyper made of the bytes that `gauge` counts. Nothing is read from it here.
    pub(in crate::gateway::inbound) fn hyper(body: Incoming, gauge: Gauge) -> ClientBody {
        ClientBody::Hyper { body, gauge }
    }

    /// The body that the stream of HTTP/3 carries. Nothing is read from it here.
    pub(in crate::gateway::inbound) fn http3(body: H3Body) -> ClientBody {
        ClientBody::Http3(body)
    }
}

impl Body for ClientBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        match self.get_mut() {
            ClientBody::Hyper { body, gauge } => Pin::new(body).poll_frame(cx).map_err(|e| {
                if gauge.over() {
                    BodyError::Wire
                } else if peer_gone(&e) || stream_gone(&e) {
                    BodyError::Gone
                } else {
                    BodyError::Malformed
                }
            }),
            ClientBody::Http3(body) => Pin::new(body).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            ClientBody::Hyper { body, .. } => body.is_end_stream(),
            ClientBody::Http3(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            ClientBody::Hyper { body, .. } => body.size_hint(),
            ClientBody::Http3(body) => body.size_hint(),
        }
    }
}

/// Whether the body of an HTTP/2 stream failed because the client reset the stream or told the connection to go away
/// (a `RST_STREAM` or a `GOAWAY` frame that came from it), or because the connection broke: errors of h2, which has no
/// source of its own, so `peer_gone` cannot see them. A reset or a `GOAWAY` that h2 made itself, for what the client
/// sent (data over the `content-length`, for one), is not one of them: the body is then malformed.
fn stream_gone(e: &hyper::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = source {
        if let Some(h2) = err.downcast_ref::<h2::Error>() {
            return h2.is_remote() || h2.is_io();
        }
        source = err.source();
    }
    false
}

/// Whether the body failed because the peer went away, not because of what it sent.
pub(in crate::gateway::inbound) fn peer_gone(e: &hyper::Error) -> bool {
    if e.is_incomplete_message() {
        return true;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = source {
        if let Some(io) = err.downcast_ref::<io::Error>()
            && matches!(
                io.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::NotConnected
                    | io::ErrorKind::TimedOut
            )
        {
            return true;
        }
        source = err.source();
    }
    false
}
