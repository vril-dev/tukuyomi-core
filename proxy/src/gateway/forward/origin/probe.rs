//! One check of a server of a group that has `health` (see `group::health`): a new connection to the server (over TLS
//! if the group has `tls`, as a request goes), one request, the status of the head of the answer, and the end of the
//! connection.
//!
//! The request is `GET <path> HTTP/1.1` with a `Host` and `Connection: close` and no other field and no body: no
//! `User-Agent`, and nothing of the request of a client, whose fields and path the check never takes. The answer is
//! read as far as its head, whose status is all that a check looks at; its body is not read, and the connection is
//! dropped, which closes it. An answer is not followed anywhere: a redirect is a status like any other. The connection
//! is made for the check and never comes from the pool of the group or goes back to it, so a check takes none of the
//! connections that wait for the requests, and no request takes one that a check made.
//!
//! The connection, the handshake of TLS, the sending of the request and the wait for the head are all bound by one
//! instant, `within` after the check was let begin. A stage that ran out is `Late` here, and it is the check's own time
//! that ran out: no other end bounds a check, so the caller counts it against the server, as a request would not. A
//! failure of the connection that is the proxy's own (`Local`: no descriptor or port is left) is the caller's to leave
//! uncounted. Where a failure of the exchange belongs is told as for a request (`attempt::failure`). A check is no
//! request: it takes nothing of the byte budget of the requests (its body is empty and holds no permit), counts
//! nothing against a server and is not counted as a failure of the group.

use std::sync::Arc;
use std::time::Duration;

use http::header::{CONNECTION, HOST};
use http::{HeaderValue, Request, Uri, Version};
use tokio::time::{Instant, timeout_at};

use super::attempt::failure;
use super::{OriginError, Sent, Stage};
use crate::config::ProxyConfig;
use crate::forward::connect::connect;
use crate::forward::group::Server;
use crate::inspect::driver::BodyHold;

/// What a check asks for: the target and the `Host`, made once for a server.
pub(in crate::gateway::forward) struct Ask {
    uri: Uri,
    host: HeaderValue,
}

impl Ask {
    /// The check of `path`, which is a path as the path of a route is (it holds no `?`), naming `host`. `None` if
    /// either cannot be put in a request, which a path and a host that the configuration has checked can.
    pub(in crate::gateway::forward) fn new(path: &str, host: &str) -> Option<Ask> {
        Some(Ask {
            uri: Uri::try_from(path).ok()?,
            host: HeaderValue::from_str(host).ok()?,
        })
    }
}

/// Checks `server`: the status of the head of its answer to `ask`, within `within` from now. `hold` is the empty body
/// that the request is sent with.
pub(in crate::gateway::forward) async fn probe(
    server: &Server,
    cfg: &ProxyConfig,
    ask: &Ask,
    hold: &Arc<BodyHold>,
    within: Duration,
) -> Result<u16, OriginError> {
    let by = Instant::now()
        .checked_add(within)
        .ok_or(OriginError::Late)?;
    let stage = Stage::until(by);
    let mut lease = connect(server.address(), server.secure(), cfg, stage).await?;
    let mut request = Request::new(Sent::new(Arc::clone(hold), None, false));
    *request.uri_mut() = ask.uri.clone();
    *request.version_mut() = Version::HTTP_11;
    let fields = request.headers_mut();
    fields.insert(HOST, ask.host.clone());
    fields.insert(CONNECTION, HeaderValue::from_static("close"));
    let base = lease.gauge.read();
    match timeout_at(stage.end, lease.sender.send_request(request)).await {
        Ok(Ok(response)) => Ok(response.status().as_u16()),
        Ok(Err(e)) => Err(failure(&e, &lease.gauge, base)),
        Err(_) => Err(OriginError::Late),
    }
}

#[cfg(test)]
mod tests;
