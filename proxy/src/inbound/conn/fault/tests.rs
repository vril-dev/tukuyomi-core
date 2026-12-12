use super::*;

/// The status of the answer of `stop`, and whether it may have the body of `upstream_error_response`.
fn of(error: OriginError, tried: bool) -> (u16, bool) {
    match upstream_stop(error, None, tried) {
        Stop::Upstream(reply) => (reply.status, true),
        Stop::Reply(reply) => (reply.status, false),
        Stop::Retry(..) | Stop::Close(_) => panic!("no answer of this kind"),
    }
}

#[test]
fn only_a_failure_that_is_the_upstreams_may_have_its_body() {
    // The upstream is not there, or does not answer, or answers with what is no response.
    for error in [
        OriginError::Unavailable,
        OriginError::Connect,
        OriginError::Head,
        OriginError::Invalid,
    ] {
        assert_eq!(of(error, false), (502, true), "{error:?}");
        assert_eq!(of(error, true), (502, true), "{error:?}");
    }
    // A request that could be sent is the upstream's failure only when a server was tried for it.
    assert_eq!(of(OriginError::Send, true), (502, true));
    assert_eq!(of(OriginError::Send, false), (502, false));
    // The proxy's own limits are 503 and no business of the upstream; the failure of the client's body without a
    // reason is the proxy's.
    for tried in [false, true] {
        assert_eq!(of(OriginError::Late, tried), (503, false));
        assert_eq!(of(OriginError::Local, tried), (503, false));
        assert_eq!(of(OriginError::Body, tried), (502, false));
    }
}

#[test]
fn a_failure_of_the_clients_body_has_the_answer_of_its_reason_and_never_the_body_of_the_upstream() {
    // A reason in the fate of the upload is the answer, whichever way the exchange ended; a client that is gone or a
    // chunked body over the limit has none.
    for (cause, status) in [
        (Cause::Idle, Some(408)),
        (Cause::Late, Some(503)),
        (Cause::Trailers, Some(400)),
        (Cause::Wire, Some(413)),
        (Cause::Malformed, Some(400)),
        (Cause::Over, None),
        (Cause::Gone, None),
    ] {
        match (cause_stop(cause), status) {
            (Stop::Reply(reply), Some(status)) => assert_eq!(reply.status, status, "{cause:?}"),
            (Stop::Close(_), None) => {}
            _ => panic!("{cause:?}"),
        }
    }
}
