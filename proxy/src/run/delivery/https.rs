//! One HTTPS exchange with an address that has been checked: a connection, a handshake that checks the certificate
//! against the name of the URL, and either one POST and the head of the answer, or one GET and the whole body of the
//! answer.
//!
//! The connection is to the `SocketAddr` that `Endpoint::address` made, as an address and never as a name, so nothing
//! is looked up here. It is HTTP/1.1, one request for one connection (`Connection: close`), with no redirect, no
//! cookie, no proxy of the environment, no credential and no pooling. The roots are the file of authorities that the
//! configuration names (`connector`), and nothing else is trusted.
//!
//! The answer to a POST is judged by the number of its status and by nothing else. A status of 2xx is a delivery, and
//! the body is not read: the connection is closed with whatever the other end still means to send, and the lengths and the
//! codings of the head are of no use to a program that reads no body and uses the connection once, so none is judged
//! (a receiver that answers 204 with `Content-Length: 0` has delivered). What hyper refuses to read as a head is no
//! answer. The head is at most 64 KiB and 64 fields, and everything that is read from the TLS stream is at most 192
//! KiB. The time is the time the caller gives, and each of the steps has its own, shorter, time; a read or a write
//! that makes no progress for 3 seconds ends the attempt. The head of the answer to a GET is as large, and the rest
//! of what is said of a GET is below.
//!
//! A GET (`get`) is for a body that has to be whole: the answer must be a 200 of HTTP/1.1 with no coding, no range and
//! no trailer, that says how long its body is (one `Content-Length`, or `chunked` and nothing else), and the body is
//! read to its end as that says: a body that is cut off, or that is not as long as it says, or that is longer than
//! the most that is taken, is no answer, and nothing of it is given. The body is read through the same stream as the
//! head, which is cut at the most bytes of the body and one MiB more for the head, the answers that come before the
//! last and the framing of chunks, and which ends after 10 seconds without progress; the whole attempt, the lookup
//! of the name included, is at most 30 seconds (`GET_TIME`, the time that the caller makes the deadline of).
//!
//! What the other end says is never kept: the result is a status or a kind (`Fault`), and for a GET the body.

use std::error::Error as _;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    HOST, TRAILER, TRANSFER_ENCODING, USER_AGENT,
};
use http::response::Parts;
use http::{Method, Request, Version};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::task::AbortHandle;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsConnector;

use super::Fault;
use super::files::Unusable;
use crate::forward::tls::{Authorities, Settings, config};
use crate::inbound::transport::io::Guarded;

/// The time of each of the steps before the exchange: the lookup of the name (`Endpoint::address`), the connection and
/// the handshake of the TLS. Each is cut short by the time of the attempt.
pub(super) const STEP_TIME: Duration = Duration::from_secs(3);
/// How long a read or a write may make no progress.
const IDLE_TIME: Duration = Duration::from_secs(3);
/// The most bytes read from the stream in all, the head of the answer at most 64 KiB and 64 fields of it.
const RECEIVED_MOST: u64 = 192 * 1024;
const HEAD_MOST: usize = 64 * 1024;
const FIELDS_MOST: usize = 64;
/// The most bytes of the body that is sent.
pub(super) const BODY_MOST: usize = 4096;
/// A GET: the whole of the attempt, the lookup of the name included; how long a read or a write of it may make no
/// progress, for the server of a list may build its answer as it is asked; and the bytes that may come besides the
/// body: the head, the answers that come before the last and the framing of chunks.
pub(super) const GET_TIME: Duration = Duration::from_secs(30);
const GET_IDLE_TIME: Duration = Duration::from_secs(10);
const GET_EXTRA: u64 = 1 << 20;

/// What a request is sent to.
pub(super) struct Destination<'a> {
    pub(super) address: SocketAddr,
    pub(super) name: &'a ServerName<'static>,
    /// The `Host`.
    pub(super) authority: &'a str,
    /// The path and the query of the request line.
    pub(super) target: &'a str,
}

/// What is sent: the type of the body, fields of the head besides the standard ones, and the body, which is at most
/// 4 KiB.
pub(super) struct Post<'a> {
    pub(super) content_type: &'static str,
    pub(super) fields: &'a [(&'static str, &'a str)],
    pub(super) body: Bytes,
}

/// The way to check the other end: the authorities of `ca_file`, with TLS 1.2 and 1.3 and HTTP/1.1.
pub(super) fn connector(ca_file: &Path) -> Result<TlsConnector, Unusable> {
    config(&Settings {
        authorities: Authorities::File(ca_file.to_path_buf()),
        server_name: None,
    })
    .map(|trust| TlsConnector::from(trust.config))
    .map_err(|_| Unusable)
}

/// Aborts the task that drives the connection when it is dropped, however the exchange ends: with the answer, with an
/// error, with the time, or with the future dropped by a caller that stops.
struct Abort(AbortHandle);

impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The end of a step: its own time, but not past the time of the attempt.
pub(super) fn within(deadline: Instant, step: Duration) -> Instant {
    deadline.min(Instant::now() + step)
}

/// The connection to `to`, with the handshake of the TLS done and the HTTP side ready: the way to send the request and
/// the guard of the task that drives the connection, which the caller keeps until it is done with the answer. Each of
/// the steps has its own time, cut short by `deadline`; a read or a write that makes no progress for `idle` ends the
/// exchange, and so does the read of the byte that follows the first `cap` of the stream after the TLS.
async fn connect(
    connector: &TlsConnector,
    to: &Destination<'_>,
    deadline: Instant,
    idle: Duration,
    cap: u64,
) -> Result<(SendRequest<Full<Bytes>>, Abort), Fault> {
    let tcp = match timeout_at(within(deadline, STEP_TIME), TcpStream::connect(to.address)).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(_)) => return Err(Fault::Connect),
        Err(_) => return Err(Fault::Timeout),
    };
    tcp.set_nodelay(true).map_err(|_| Fault::Local)?;
    let tls = match timeout_at(
        within(deadline, STEP_TIME),
        connector.connect(to.name.clone(), tcp),
    )
    .await
    {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => return Err(handshake_fault(&e)),
        Err(_) => return Err(Fault::Timeout),
    };
    // The cap and the idle time are those of the stream after the TLS, the bytes the head and the body come in.
    let (guarded, _) = Guarded::new(tls, Bytes::new(), idle, idle, cap);
    let (sender, connection) = http1::Builder::new()
        .max_headers(FIELDS_MOST)
        .max_header_size(HEAD_MOST)
        .max_buf_size(HEAD_MOST)
        .handshake(TokioIo::new(guarded))
        .await
        .map_err(|_| Fault::Local)?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok((sender, Abort(driver.abort_handle())))
}

/// Sends `post` to `to` and gives the status of the final answer, which is 2xx. The other statuses are `Fault::Http`.
pub(super) async fn post(
    connector: &TlsConnector,
    to: &Destination<'_>,
    post: &Post<'_>,
    deadline: Instant,
) -> Result<u16, Fault> {
    if post.body.len() > BODY_MOST {
        return Err(Fault::Local);
    }
    let (mut sender, _driver) = connect(connector, to, deadline, IDLE_TIME, RECEIVED_MOST).await?;
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(to.target)
        .header(HOST, to.authority)
        .header(USER_AGENT, "tukuyomi-proxy")
        .header(CONNECTION, "close")
        .header(CONTENT_TYPE, post.content_type);
    for (name, value) in post.fields {
        request = request.header(*name, *value);
    }
    let request = request
        .body(Full::new(post.body.clone()))
        .map_err(|_| Fault::Local)?;
    let response = match timeout_at(deadline, sender.send_request(request)).await {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => return Err(fault_of(&e)),
        Err(_) => return Err(Fault::Timeout),
    };
    judge(response.status().as_u16())
}

/// Sends a GET to `to` and gives the body of the final answer, which is a 200 and whole (see the head of this file),
/// of at most `most` bytes. The other statuses are `Fault::Http`; an answer that is not whole, or is more than is
/// taken, is `Fault::InvalidResponse`.
pub(super) async fn get(
    connector: &TlsConnector,
    to: &Destination<'_>,
    most: usize,
    deadline: Instant,
) -> Result<Vec<u8>, Fault> {
    let cap = u64::try_from(most)
        .ok()
        .and_then(|most| most.checked_add(GET_EXTRA))
        .ok_or(Fault::Local)?;
    let (mut sender, _driver) = connect(connector, to, deadline, GET_IDLE_TIME, cap).await?;
    let request = Request::builder()
        .method(Method::GET)
        .uri(to.target)
        .header(HOST, to.authority)
        .header(USER_AGENT, "tukuyomi-proxy")
        .header(ACCEPT_ENCODING, "identity")
        .header(CONNECTION, "close")
        .body(Full::new(Bytes::new()))
        .map_err(|_| Fault::Local)?;
    // The request, the head and the body are one step of the attempt: the time is not given again for each frame.
    match timeout_at(deadline, whole(&mut sender, request, most)).await {
        Ok(done) => done,
        Err(_) => Err(Fault::Timeout),
    }
}

/// How the body of the answer of a GET ends.
enum Framing {
    /// After as many bytes as the `Content-Length` says.
    Length(usize),
    /// With the last chunk, which hyper reads.
    Chunked,
}

/// The request sent, and the body of its answer read to its end.
async fn whole(
    sender: &mut SendRequest<Full<Bytes>>,
    request: Request<Full<Bytes>>,
    most: usize,
) -> Result<Vec<u8>, Fault> {
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| fault_of(&e))?;
    let (parts, mut incoming) = response.into_parts();
    let framing = framing(&parts, most)?;
    // The room is made before the first byte, for the most that is read (a body of a length: that length), and is
    // never outgrown.
    let mut body = Vec::new();
    body.try_reserve_exact(match framing {
        Framing::Length(length) => length,
        Framing::Chunked => most,
    })
    .map_err(|_| Fault::Local)?;
    // The end is the end of the frames and nothing else: a body that is cut off is an error of hyper here.
    while let Some(frame) = incoming.frame().await {
        let frame = frame.map_err(|e| body_fault(&e))?;
        // What is not data is the trailers, which are not taken.
        let data = frame.into_data().map_err(|_| Fault::InvalidResponse)?;
        if body
            .len()
            .checked_add(data.len())
            .is_none_or(|all| all > most)
        {
            return Err(Fault::InvalidResponse);
        }
        body.extend_from_slice(&data);
    }
    match framing {
        Framing::Length(length) if body.len() != length => Err(Fault::InvalidResponse),
        _ => Ok(body),
    }
}

/// The head of the final answer of a GET, judged: a 200 of HTTP/1.1 with no coding, no range and no trailer, whose body
/// has either one `Content-Length` of at most `most` or the one coding `chunked`, and no other way to end. The
/// other statuses are `Fault::Http`, as for a POST, and a redirect is not followed.
fn framing(parts: &Parts, most: usize) -> Result<Framing, Fault> {
    match parts.status.as_u16() {
        200 => {}
        status @ 201..=599 => return Err(Fault::Http(status)),
        _ => return Err(Fault::InvalidResponse),
    }
    let headers = &parts.headers;
    if parts.version != Version::HTTP_11
        || headers.contains_key(CONTENT_ENCODING)
        || headers.contains_key(CONTENT_RANGE)
        || headers.contains_key(TRAILER)
    {
        return Err(Fault::InvalidResponse);
    }
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    let mut codings = headers.get_all(TRANSFER_ENCODING).iter();
    match (lengths.next(), codings.next()) {
        (Some(length), None) if lengths.next().is_none() => {
            let length = std::str::from_utf8(length.as_bytes())
                .ok()
                .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|digits| digits.parse::<u64>().ok())
                .and_then(|length| usize::try_from(length).ok())
                .filter(|length| *length <= most)
                .ok_or(Fault::InvalidResponse)?;
            Ok(Framing::Length(length))
        }
        (None, Some(coding))
            if codings.next().is_none() && coding.as_bytes().eq_ignore_ascii_case(b"chunked") =>
        {
            Ok(Framing::Chunked)
        }
        // Both, neither (a body that ends with the connection cannot be told from one that was cut off), a line that
        // is repeated and any other coding.
        _ => Err(Fault::InvalidResponse),
    }
}

/// The kind of a failure of the exchange once the connection is made.
fn fault_of(e: &hyper::Error) -> Fault {
    if e.is_parse() {
        return Fault::InvalidResponse;
    }
    let mut cause = e.source();
    while let Some(next) = cause {
        if let Some(io) = next.downcast_ref::<io::Error>() {
            return match io.kind() {
                io::ErrorKind::TimedOut => Fault::Timeout,
                // A failure of the TLS in the middle of the answer.
                io::ErrorKind::InvalidData => Fault::Tls,
                // The read that went past the cap: the answer is more than is taken.
                io::ErrorKind::Other => Fault::InvalidResponse,
                _ => Fault::Connect,
            };
        }
        cause = next.source();
    }
    Fault::Connect
}

/// The kind of a failure while the body of a GET is read: a time that ran out and a failure of the TLS keep their kinds,
/// and anything else (the connection closed before the body is whole, a framing that is wrong, the read that went past
/// the cap) is an answer that is not whole. The failure of the TLS is told by the error of rustls that it carries, and
/// not by `InvalidData` as `fault_of` does: the reader of chunks of hyper gives `InvalidData` as well (a size that
/// overflows, an extension that is not allowed, trailers over the limit), and that is not the TLS.
fn body_fault(e: &hyper::Error) -> Fault {
    let mut cause = e.source();
    while let Some(next) = cause {
        if let Some(io) = next.downcast_ref::<io::Error>() {
            if io.kind() == io::ErrorKind::TimedOut {
                return Fault::Timeout;
            }
            if io
                .get_ref()
                .is_some_and(|inner| inner.is::<rustls::Error>())
            {
                return Fault::Tls;
            }
        }
        cause = next.source();
    }
    Fault::InvalidResponse
}

/// The kind of a failure of the handshake: a connection that was closed or reset in it may pass (`Connect`), and a
/// certificate or a protocol that does not fit does not (`Tls`).
fn handshake_fault(e: &io::Error) -> Fault {
    match e.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe => Fault::Connect,
        _ => Fault::Tls,
    }
}

/// The number of the status of the final answer, judged: 2xx is a delivery, 3xx to 5xx are not (`Fault::Http`, and
/// nothing is followed), and a 1xx and a status past 599 are no answer.
fn judge(status: u16) -> Result<u16, Fault> {
    match status {
        200..=299 => Ok(status),
        300..=599 => Err(Fault::Http(status)),
        _ => Err(Fault::InvalidResponse),
    }
}

#[cfg(test)]
mod tests;
