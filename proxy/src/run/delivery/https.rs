//! One HTTPS exchange with an address that has been checked: a connection, a handshake that checks the certificate
//! against the name of the URL, one POST, and the head of the answer.
//!
//! The connection is to the `SocketAddr` that `Endpoint::address` made, as an address and never as a name, so nothing
//! is looked up here. It is HTTP/1.1, one request for one connection (`Connection: close`), with no redirect, no
//! cookie, no proxy of the environment, no credential and no pooling. The roots are the file of authorities that the
//! configuration names (`connector`), and nothing else is trusted.
//!
//! The answer is judged by the number of its status and by nothing else. A status of 2xx is a delivery, and the body
//! is not read: the connection is closed with whatever the other end still means to send, and the lengths and the
//! codings of the head are of no use to a program that reads no body and uses the connection once, so none is judged
//! (a receiver that answers 204 with `Content-Length: 0` has delivered). What hyper refuses to read as a head is no
//! answer. The head is at most 64 KiB and 64 fields, and everything that is read from the TLS stream is at most 192
//! KiB. The time is the time the caller gives, and each of the steps has its own, shorter, time; a read or a write
//! that makes no progress for 3 seconds ends the attempt.
//!
//! What the other end says is never kept: the result is a status or a kind (`Fault`).

use std::error::Error as _;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_TYPE, HOST, USER_AGENT};
use http::{Method, Request};
use http_body_util::Full;
use hyper::client::conn::http1;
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

/// The times of the steps of an attempt; each is cut short by the time of the attempt.
/// The time to look up the name, which is a step of the attempt as well (`Endpoint::address`).
pub(super) const DNS_TIME: Duration = Duration::from_secs(3);
const TCP_TIME: Duration = Duration::from_secs(3);
const TLS_TIME: Duration = Duration::from_secs(3);
/// How long a read or a write may make no progress.
const IDLE_TIME: Duration = Duration::from_secs(3);
/// The most bytes read from the stream in all, the head of the answer at most 64 KiB and 64 fields of it.
const RECEIVED_MOST: u64 = 192 * 1024;
const HEAD_MOST: usize = 64 * 1024;
const FIELDS_MOST: usize = 64;
/// The most bytes of the body that is sent.
pub(super) const BODY_MOST: usize = 4096;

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
    let tcp = match timeout_at(within(deadline, TCP_TIME), TcpStream::connect(to.address)).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(_)) => return Err(Fault::Connect),
        Err(_) => return Err(Fault::Timeout),
    };
    tcp.set_nodelay(true).map_err(|_| Fault::Local)?;
    let tls = match timeout_at(
        within(deadline, TLS_TIME),
        connector.connect(to.name.clone(), tcp),
    )
    .await
    {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => return Err(handshake_fault(&e)),
        Err(_) => return Err(Fault::Timeout),
    };
    // The cap and the idle time are those of the stream after the TLS, the bytes the head and the body come in.
    let (guarded, _) = Guarded::new(tls, Bytes::new(), IDLE_TIME, IDLE_TIME, RECEIVED_MOST);
    let (mut sender, connection) = http1::Builder::new()
        .max_headers(FIELDS_MOST)
        .max_header_size(HEAD_MOST)
        .max_buf_size(HEAD_MOST)
        .handshake(TokioIo::new(guarded))
        .await
        .map_err(|_| Fault::Local)?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let _driver = Abort(driver.abort_handle());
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
