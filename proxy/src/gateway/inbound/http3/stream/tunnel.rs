//! The stream of an extended CONNECT, as the client side of a tunnel that `forward::tunnel` copies to and from.
//!
//! Once the proxy has answered with 200 (see `respond::open`) the stream carries nothing but the bytes of the tunnel,
//! in DATA frames each way (RFC 9114, section 4.4; RFC 9220). `H3Tunnel` reads the DATA frames of the request stream
//! and gives their payload as bytes (the frames have no relation to the sizes of the reads that the copy makes), and it
//! writes the bytes that it is given as DATA frames of the response stream. The copy asks again and again, and a read
//! of frames and a write of a frame are not safe to cancel, so the type holds the read and the write that it has begun
//! as futures (as `H3Body` holds its read): a read is ended by the next read, and a write by the next write, by a flush
//! or by the end of the stream. A write is taken as soon as it is begun, and a client that does not take the bytes
//! holds the next write back, which is bounded by `response_idle` from outside (`Guarded`).
//!
//! The end of the client's stream is the end of the bytes, and a reset of it is an error of the copy, as the reset of
//! a connection of TCP is: the upstream is closed with it (RFC 9114, section 4.4 asks for that), and so it is when the
//! client stops the response stream (`STOP_SENDING`) or the connection is lost. That the client has taken in the end of
//! the response (`stopped` gives `None`) is none of these: it is how a tunnel that the upstream closed first goes on,
//! and the client still sends. The copy ends the response with `poll_shutdown`, once the upstream is done; a response
//! that is dropped before that is reset (see `Sending`), so that an end that is not a clean one does not look like one.
//! `delivered` waits for the client to take in the end that the copy gave, which a connection that is closed first can
//! drop. What the client still sends is stopped when the reader is dropped. The stream is looked at for what the client
//! did to it when the copy reads or writes: one that does neither (the client has ended its stream, and the upstream is
//! quiet) leaves a `STOP_SENDING` unseen until the copy ends by its times.
//!
//! A frame that a tunnel has not is a fault of the whole connection (RFC 9114, section 4.4): a second HEADERS frame
//! (which `Frames` gives as a trailer section), the other frames that a request stream does not have, and a stream that
//! ends inside a frame. The code is set in the `Fault` that the task of the stream reads once the tunnel is over. A
//! DATA frame with no payload and a frame of a type that is not known are passed over (see `Frames`).

use std::future::Future;
use std::io;
use std::mem;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use quinn::{StoppedError, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::timeout;

use crate::inbound::http3::body::{Fault, Item, Reader, Step};
use crate::inbound::http3::respond::{Sending, Sent};
use crate::inbound::http3::wire::code::H3_FRAME_UNEXPECTED;
use crate::inbound::http3::wire::frame::{DATA, Failure, write_head};

/// The bytes that a DATA frame that is written has at the most: those of one buffer of the copy.
const PIECE: usize = 8 * 1024;

type Reading = Pin<Box<dyn Future<Output = (Reader, Step)> + Send>>;
type Writing = Pin<Box<dyn Future<Output = (Sending, Sent)> + Send>>;
type Stopped = Pin<Box<dyn Future<Output = Result<Option<VarInt>, StoppedError>> + Send>>;

/// The bytes from the client.
enum Inbound {
    Idle(Reader),
    /// A read that has begun and is waited for.
    Reading(Reading),
    /// The client ended its stream.
    End,
    Failed,
}

/// The bytes to the client.
enum Outbound {
    Idle(Sending),
    /// A write that has begun and is waited for.
    Writing(Writing),
    /// The end of the response was written.
    Shut,
    Failed,
}

/// The client side of a tunnel: the stream of an extended CONNECT, after its 200.
pub struct H3Tunnel {
    from: Inbound,
    /// What of the payload of a DATA frame the buffer of the last read had no room for.
    kept: Bytes,
    to: Outbound,
    /// The response stream stopped by the client or lost; none once it has told.
    stopped: Option<Stopped>,
    /// The client stopped the stream or the connection is lost.
    broken: bool,
    fault: Arc<Fault>,
}

impl H3Tunnel {
    /// The tunnel that reads from `reader` and writes to `sending`, whose `stopped` is the future of the stream of
    /// `sending` made before it was handed over. A fault of the connection that the frames show is set in `fault`.
    pub fn new(
        reader: Reader,
        sending: Sending,
        stopped: impl Future<Output = Result<Option<VarInt>, StoppedError>> + Send + 'static,
        fault: Arc<Fault>,
    ) -> H3Tunnel {
        H3Tunnel {
            from: Inbound::Idle(reader),
            kept: Bytes::new(),
            to: Outbound::Idle(sending),
            stopped: Some(Box::pin(stopped)),
            broken: false,
            fault,
        }
    }

    /// If the tunnel ended the response (the upstream was done), waits until the client has taken the end in, for
    /// `idle` at the most, as `respond::write` waits for the end of any response: a connection that is closed before
    /// has can drop what is not out yet. A response that was reset, and one that the client has taken in already, are
    /// not waited for.
    pub async fn delivered(&mut self, idle: Duration) {
        if let (Outbound::Shut, Some(stopped)) = (&self.to, &mut self.stopped) {
            let _ = timeout(idle, stopped).await;
        }
    }

    /// Looks at what the client did to the response stream: it is an error once the client stopped it, or the
    /// connection was lost. That the client has taken the whole end of the response is none of that, and the stream is
    /// not looked at again.
    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if let Some(stopped) = &mut self.stopped
            && let Poll::Ready(told) = stopped.as_mut().poll(cx)
        {
            self.stopped = None;
            self.broken = !matches!(told, Ok(None));
        }
        if self.broken {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }

    /// The read has failed with `failure`: what it says of the connection is kept for the task of the stream, and the
    /// reader is dropped, which stops what the client still sends.
    fn failed(&mut self, failure: Failure) -> io::Error {
        self.from = Inbound::Failed;
        // A second HEADERS frame that is over the size of a section is no better than one that is not.
        let code = match failure {
            Failure::TooLarge => Some(H3_FRAME_UNEXPECTED),
            other => other.connection_code(),
        };
        match code {
            Some(code) => {
                self.fault.set(code);
                io::Error::new(io::ErrorKind::InvalidData, "a frame that a tunnel has not")
            }
            None => io::ErrorKind::ConnectionReset.into(),
        }
    }

    /// Waits for the write that has begun, if there is one.
    fn settle(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Outbound::Writing(writing) = &mut self.to {
            let (sending, sent) = ready!(writing.as_mut().poll(cx));
            match sent {
                Sent::Taken => self.to = Outbound::Idle(sending),
                // `sending` is dropped here, and the stream is reset.
                Sent::Broken | Sent::Late => {
                    self.to = Outbound::Failed;
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for H3Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check(cx)?;
        loop {
            if !this.kept.is_empty() {
                let len = this.kept.len().min(buf.remaining());
                buf.put_slice(&this.kept[..len]);
                this.kept.advance(len);
                return Poll::Ready(Ok(()));
            }
            match &mut this.from {
                Inbound::Idle(_) => match mem::replace(&mut this.from, Inbound::Failed) {
                    Inbound::Idle(reader) => this.from = Inbound::Reading(Box::pin(reader.step())),
                    // Not reached: the state was `Idle`. It is put back as it was, not read as the end.
                    other => this.from = other,
                },
                Inbound::Reading(reading) => {
                    let (reader, step) = ready!(reading.as_mut().poll(cx));
                    match step {
                        Ok(Item::Data(bytes)) => {
                            this.kept = bytes;
                            this.from = Inbound::Idle(reader);
                        }
                        Ok(Item::End) => {
                            this.from = Inbound::End;
                            return Poll::Ready(Ok(()));
                        }
                        // The stream has no frame but DATA after its HEADERS.
                        Ok(Item::Trailers(_)) => {
                            return Poll::Ready(Err(this.failed(Failure::Unexpected)));
                        }
                        // A body that goes over its length: the tunnel has no length.
                        Ok(Item::Over) => {
                            this.from = Inbound::Failed;
                            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                        }
                        Err(failure) => return Poll::Ready(Err(this.failed(failure))),
                    }
                }
                Inbound::End => return Poll::Ready(Ok(())),
                Inbound::Failed => return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            }
        }
    }
}

impl AsyncWrite for H3Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check(cx)?;
        ready!(this.settle(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Outbound::Idle(sending) = mem::replace(&mut this.to, Outbound::Failed) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let len = buf.len().min(PIECE);
        let mut head = Vec::with_capacity(9);
        write_head(&mut head, DATA, len);
        let chunks = [Bytes::from(head), Bytes::copy_from_slice(&buf[..len])];
        // The time that the write has is the copy's: it is waited for by the next write, which is held back until
        // this one is taken, and `Guarded` bounds that.
        this.to = Outbound::Writing(Box::pin(sending.send(chunks, Duration::MAX)));
        // The write begins now, for it is waited for only when the copy writes again or has nothing to read.
        if let Poll::Ready(Err(e)) = this.settle(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check(cx)?;
        this.settle(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.settle(cx))?;
        match &mut this.to {
            Outbound::Idle(sending) => {
                if !sending.finish() {
                    this.to = Outbound::Failed;
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                this.to = Outbound::Shut;
                Poll::Ready(Ok(()))
            }
            Outbound::Shut => Poll::Ready(Ok(())),
            Outbound::Writing(_) | Outbound::Failed => {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }
        }
    }
}
