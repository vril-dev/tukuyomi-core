//! What a failure means for the client: a failure of the exchange with the upstream, and a failure of the body of the
//! request while it is passed on.

use crate::forward::origin::OriginError;
use crate::inbound::answer::{Reply, Stop};
use crate::inbound::upload::{Cause, Fate};

/// The reason of the record of a request whose client went away before it came to an answer.
pub(super) const PEER_CLOSED: &str = "peer closed during the body";

/// What the failure of the exchange with the upstream means for the client. `fate` is there if the body of the request
/// was passed on while the client sent it: part of it may have gone to the upstream already, so a failure that comes
/// after the request was sent says so, unless all of the body had been handed on by then: the failure is then the
/// one of a request whose body was held. `tried` is whether a server was tried at all. A failure is the upstream's
/// (`Stop::Upstream`, whose answer may have the body of `upstream_error_response`) when there is no server to use
/// (`Unavailable`), when the connection to a server failed (`Connect`), when what a server answered was no response
/// (`Head`, `Invalid`), and when a request that was made could not be sent to a server that was tried (`Send`). It is
/// not when the request could not be made (`Send` with no server tried), when the request time ended (`Late`), when
/// the proxy could not make a connection of its own (`Local`) and when the body of the client failed (`Body`): those
/// are answered as before.
pub(super) fn upstream_stop(error: OriginError, fate: Option<&Fate>, tried: bool) -> Stop {
    let reply = match error {
        OriginError::Unavailable => Reply::failed(502, "upstream unavailable"),
        OriginError::Connect => Reply::failed(502, "upstream connection failed"),
        OriginError::Send | OriginError::Head if fate.is_some_and(|fate| !fate.handed()) => {
            Reply::failed(502, "upstream failed while the body was sent on")
        }
        OriginError::Send => Reply::failed(502, "upstream send failed"),
        OriginError::Head => Reply::failed(502, "upstream response head failed"),
        OriginError::Invalid => Reply::failed(502, "upstream response invalid"),
        // Not the fault of the upstream: the answers of the proxy's own limits are 503.
        OriginError::Late => Reply::failed(503, "request time used up"),
        OriginError::Local => Reply::failed(503, "local connection failure"),
        // The client's side of the body failed. Without a reason in the fate this is a fault of ours.
        OriginError::Body => match fate.and_then(Fate::cause) {
            Some(cause) => return cause_stop(cause),
            None => Reply::failed(502, "upstream send failed"),
        },
    };
    let theirs = match error {
        OriginError::Unavailable
        | OriginError::Connect
        | OriginError::Head
        | OriginError::Invalid => true,
        OriginError::Send => tried,
        OriginError::Late | OriginError::Local | OriginError::Body => false,
    };
    if theirs {
        Stop::Upstream(reply)
    } else {
        Stop::Reply(reply)
    }
}

/// The answer to a client whose body failed while it was passed on to the upstream. A chunked body that passes the
/// limit, and a client that is gone, get none: the connection is closed.
fn cause_stop(cause: Cause) -> Stop {
    match cause {
        Cause::Idle => Reply::rejected(408, "body not received in time").into(),
        Cause::Late => Reply::failed(503, "request time used up").into(),
        Cause::Over => Stop::Close("body over the limit while it was sent on"),
        Cause::Trailers => Reply::rejected(400, "request trailers not supported").into(),
        Cause::Wire => Reply::rejected(413, "body over the limit on the wire").into(),
        Cause::Gone => Stop::Close(PEER_CLOSED),
        Cause::Malformed => Reply::rejected(400, "malformed body").into(),
    }
}

#[cfg(test)]
mod tests;
