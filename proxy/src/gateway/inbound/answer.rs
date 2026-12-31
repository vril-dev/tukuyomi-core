//! What a request is answered with: its reply and class, the answer table, the empty response (with a `Retry-After`
//! when the client is to wait), the response that holds
//! the file of a challenge of the CA, the response that has the body that the configuration gives (see `body`), the
//! answers that are written to the socket as bytes, and what the record of the request is made of.

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderValue, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use tukuyomi_kernel::{Matched, Reason, Refused, Verdict};

use crate::config::ResponseMode;
use crate::forward::origin::OriginBody;
use crate::inbound::head::{Head, Reject};
use crate::inbound::upload::Fate;
use crate::inspect::driver::{BodyHold, Judge, Outcome};
use crate::log::Seat;
use crate::log::counters::RuleHit;
use crate::log::record::Seen;
use crate::policy::Refusal;

/// How a connection ended, for the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Class {
    /// The request was allowed and the response head was sent.
    Forwarded,
    /// An inspection rule blocked the request.
    Blocked,
    /// The request was refused as malformed, too large or not supported.
    Rejected,
    /// A listener that redirects to https sent the client there.
    Redirected,
    /// The proxy answered the request itself: the challenge of the CA that issues the certificates with `acme`.
    Answered,
    /// The request was not served for a reason on our side: busy, unavailable, an upstream failure.
    Failed,
    /// No answer was written.
    Closed,
}

impl Class {
    pub(super) fn name(self) -> &'static str {
        match self {
            Class::Forwarded => "forwarded",
            Class::Blocked => "blocked",
            Class::Rejected => "rejected",
            Class::Redirected => "redirected",
            Class::Answered => "answered",
            Class::Failed => "failed",
            Class::Closed => "closed",
        }
    }
}

/// An answer, or the lack of one, as the record shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Reply {
    pub(super) status: u16,
    pub(super) class: Class,
    /// A fixed text; never a value from the request.
    pub(super) reason: &'static str,
    pub(super) rule: Option<i64>,
    /// The answer points at a fault in this program and also gets a line of its own in the record.
    pub(super) internal: bool,
}

impl Reply {
    /// Nothing was answered.
    pub(super) const NONE: Reply = Reply {
        status: 0,
        class: Class::Closed,
        reason: "no answer",
        rule: None,
        internal: false,
    };

    pub(super) fn rejected(status: u16, reason: &'static str) -> Reply {
        Reply {
            status,
            class: Class::Rejected,
            reason,
            rule: None,
            internal: false,
        }
    }

    /// The client was sent to the https address of its request.
    pub(super) fn redirected() -> Reply {
        Reply {
            status: 308,
            class: Class::Redirected,
            reason: "redirected",
            rule: None,
            internal: false,
        }
    }

    /// The challenge of the CA was answered with `status`: 200 with the file, or 404.
    pub(super) fn answered(status: u16) -> Reply {
        Reply {
            status,
            class: Class::Answered,
            reason: "acme challenge",
            rule: None,
            internal: false,
        }
    }

    pub(super) fn failed(status: u16, reason: &'static str) -> Reply {
        Reply {
            status,
            class: Class::Failed,
            reason,
            rule: None,
            internal: false,
        }
    }

    /// The response of the upstream was sent. `passed` is how the request was let through.
    pub(super) fn forwarded(status: u16, passed: Passed) -> Reply {
        let (reason, rule) = match passed {
            Passed::Allowed => ("forwarded", None),
            Passed::Detected { rule } => ("detected by a rule", Some(rule)),
            Passed::Bypassed => ("bypassed by a route", None),
        };
        Reply {
            status,
            class: Class::Forwarded,
            reason,
            rule,
            internal: false,
        }
    }

    /// A rule stopped the response of the upstream: the answer has the status of the rule, and the response is not sent.
    pub(super) fn response_blocked(status: u16, rule: i64) -> Reply {
        Reply {
            status,
            class: Class::Blocked,
            reason: "response blocked by a rule",
            rule: Some(rule),
            internal: false,
        }
    }

    /// The response of the upstream was sent although a rule found something in it, because the rules only detect
    /// or the route does: the rule is for the record.
    pub(super) fn response_detected(mut self, rule: i64) -> Reply {
        self.reason = "response detected by a rule";
        self.rule = Some(rule);
        self
    }

    /// The response of the upstream was sent although its inspection failed, because the route only detects.
    pub(super) fn response_unjudged(mut self) -> Reply {
        self.reason = "response inspection failed";
        self
    }

    pub(super) fn internal(status: u16, reason: &'static str) -> Reply {
        Reply {
            internal: true,
            ..Reply::failed(status, reason)
        }
    }

    /// The answer of a head refusal that has one.
    pub(super) fn of(reject: Reject) -> Reply {
        Reply::rejected(reject.status().unwrap_or(400), reject.reason())
    }

    /// The request was turned away by the policy of the configuration (see `policy`).
    pub(super) fn refused(refusal: Refusal) -> Reply {
        Reply::rejected(refusal.status(), refusal.reason())
    }

    /// A policy turned the request away: the `access`, the list of the reputation store or the rate limit for the
    /// `Host`, or the access list of the route (see `policy`). No other answer is a rejection with 403 or 429.
    pub(super) fn policy_refused(&self) -> bool {
        self.class == Class::Rejected && matches!(self.status, 403 | 429)
    }

    /// What a rule did to the request, if one decided it: it blocked it, or it matched while the rules only detect.
    pub(super) fn hit(&self) -> Option<RuleHit> {
        match (self.class, self.rule) {
            (Class::Blocked, _) => Some(RuleHit::Block),
            (Class::Forwarded, Some(_)) => Some(RuleHit::Detect),
            _ => None,
        }
    }
}

/// Why the exchange ends without a response to forward.
pub(super) enum Stop {
    Reply(Reply),
    /// The same, for a failure of the exchange with the upstream that is the upstream's (see `conn::fault`): its
    /// answer may have the body of `upstream_error_response`.
    Upstream(Reply),
    /// The same, and the answer says in `Retry-After` how many seconds the client has to wait.
    Retry(Reply, u32),
    /// Close the connection without an answer; the text is for the record.
    Close(&'static str),
}

impl From<Reply> for Stop {
    fn from(reply: Reply) -> Stop {
        Stop::Reply(reply)
    }
}

impl From<Refusal> for Stop {
    fn from(refusal: Refusal) -> Stop {
        let reply = Reply::refused(refusal);
        match refusal.retry_after() {
            Some(seconds) => Stop::Retry(reply, seconds),
            None => Stop::Reply(reply),
        }
    }
}

impl From<Reject> for Stop {
    fn from(reject: Reject) -> Stop {
        match reject.status() {
            Some(_) => Stop::Reply(Reply::of(reject)),
            None => Stop::Close(reject.reason()),
        }
    }
}

/// The service error that makes hyper drop the connection without writing anything.
#[derive(Debug)]
pub(super) struct Abort;

impl std::fmt::Display for Abort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("connection closed without an answer")
    }
}

impl std::error::Error for Abort {}

/// The response body: empty for our own answers, the upstream's for a forwarded request, the bytes of the file that
/// answers the challenge of the CA, and the body that the configuration gives (see `with_body`).
pub(super) enum Out {
    Empty,
    /// One piece of data, which is gone once it is taken.
    Bytes(Option<Bytes>),
    Origin(Pin<Box<OriginBody>>),
    /// The response of the upstream behind the bytes of it that were held for the inspection.
    Held(Held),
}

/// A response of the upstream whose first bytes were held, and inspected before its head was sent: those bytes, the
/// piece of a later frame that came with them, and the rest of the body. The bytes carry their share of the byte
/// budget (see `conn::response::Counted`): it goes back with the last of them, when it has been written.
pub(super) struct Held {
    first: Option<Arc<BodyHold>>,
    behind: Bytes,
    rest: Pin<Box<OriginBody>>,
}

impl Held {
    pub(super) fn new(first: Arc<BodyHold>, behind: Bytes, rest: OriginBody) -> Held {
        Held {
            first: Some(first),
            behind,
            rest: Box::pin(rest),
        }
    }

    fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        if let Some(first) = self.first.take() {
            // The budget goes back with the last piece of these bytes, which is the frame, once it has been written.
            return Poll::Ready(Some(Ok(Frame::data(first.bytes.clone()))));
        }
        if !self.behind.is_empty() {
            return Poll::Ready(Some(Ok(Frame::data(std::mem::take(&mut self.behind)))));
        }
        self.rest.as_mut().poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.first.is_none() && self.behind.is_empty() && self.rest.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let ahead = self.first.as_ref().map_or(0, |first| first.bytes.len()) + self.behind.len();
        let ahead = u64::try_from(ahead).unwrap_or(u64::MAX);
        let mut hint = self.rest.size_hint();
        // The upper bound goes first: a lower one may not pass it.
        if let Some(upper) = hint.upper() {
            hint.set_upper(upper.saturating_add(ahead));
        }
        hint.set_lower(hint.lower().saturating_add(ahead));
        hint
    }
}

impl Body for Out {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        match self.get_mut() {
            Out::Empty => Poll::Ready(None),
            Out::Bytes(data) => Poll::Ready(data.take().map(|data| Ok(Frame::data(data)))),
            Out::Origin(body) => body.as_mut().poll_frame(cx),
            Out::Held(held) => held.poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Out::Empty => true,
            Out::Bytes(data) => data.is_none(),
            Out::Origin(body) => body.is_end_stream(),
            Out::Held(held) => held.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Out::Empty => SizeHint::with_exact(0),
            Out::Bytes(data) => SizeHint::with_exact(
                data.as_ref()
                    .map_or(0, |data| u64::try_from(data.len()).unwrap_or(u64::MAX)),
            ),
            Out::Origin(body) => body.size_hint(),
            Out::Held(held) => held.size_hint(),
        }
    }
}

/// The upstream a request went to, for the record: the name of the group, and the address of the server that was
/// tried last, if any was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Via {
    pub(super) group: Arc<str>,
    pub(super) server: Option<SocketAddr>,
}

/// The size of the body of a request, for the record: its `Content-Length` if it has one, the bytes that were held,
/// and the body that followed them when it was passed on while it was read.
pub(super) struct Sizes {
    declared: Option<u64>,
    held: u64,
    rest: Option<Arc<Fate>>,
    /// The held bytes were inspected and the body goes on behind them.
    cut: bool,
}

impl Sizes {
    /// A body that was held whole: `held` bytes were read.
    pub(super) fn whole(declared: Option<u64>, held: usize) -> Sizes {
        Sizes {
            declared,
            held: u64::try_from(held).unwrap_or(u64::MAX),
            rest: None,
            cut: false,
        }
    }

    /// A body that was passed on behind the `held` bytes. `inspected` tells whether those bytes were inspected.
    pub(super) fn passed(
        declared: Option<u64>,
        held: usize,
        rest: Arc<Fate>,
        inspected: bool,
    ) -> Sizes {
        Sizes {
            declared,
            held: u64::try_from(held).unwrap_or(u64::MAX),
            rest: Some(rest),
            cut: inspected,
        }
    }

    /// What the record adds for the body: its length, which is the `Content-Length` if the request has one and
    /// otherwise what was read so far, and for a body that was cut the length that was inspected. Nothing for a
    /// request with no body.
    pub(super) fn lengths(&self) -> Option<(u64, Option<u64>)> {
        let length = self
            .declared
            .unwrap_or_else(|| self.rest.as_ref().map_or(self.held, |rest| rest.seen()));
        (length != 0).then_some((length, self.cut.then_some(self.held)))
    }
}

/// How the record of a request is kept (see `conn::keep`).
#[derive(Default)]
pub(super) struct Keeping {
    /// The place in the queue of the records that is kept for the record of a request of a route whose records are
    /// required. It is held from the admission of the request until its record is queued.
    pub(super) seat: Option<Seat>,
    /// The route keeps only the records of the requests that `Noted::security` picks.
    pub(super) only_security: bool,
    /// The request was turned away because the shipper is behind: its answer is counted, and no record is written
    /// for it, for it would use up the room that is left before the records not yet shipped are deleted.
    pub(super) counted_only: bool,
    /// The request got as far as the end of the choice of its route (see `conn::keep`): from then on it waits for
    /// its body, the inspection or the upstream, and its service can be dropped before it comes to an answer.
    pub(super) admitted: bool,
    /// The inspection did not let the request through: a rule blocked it, it could not be inspected, or it could
    /// not be asked or did not answer.
    pub(super) stopped: bool,
}

/// What the record shows of a request besides the time it took: its number, its reply, the address of the client it
/// is recorded under, its method, `Host` and path if its head passed the check, the upstream it went to, if it got as
/// far as that, the size of its body, if it has one, and the generation whose rules gave a verdict, with that verdict
/// and the rules that matched the request, if any did, and how the record is kept. The record shows the generation, the
/// mode and the rules; the counters read the verdict. Only numbers, fixed texts, the name of a group from the
/// configuration, addresses in their canonical forms and the request's own text as the record writes it (see
/// `log::record`), so nothing the peer sent gets in as it is. It also says whether the response may carry `X-WAF-Hit`
/// and `X-WAF-RuleIDs`, which the record does not show.
pub(super) struct Noted {
    pub(super) id: String,
    pub(super) reply: Reply,
    pub(super) client: IpAddr,
    pub(super) seen: Option<Seen>,
    pub(super) via: Option<Via>,
    pub(super) body: Option<Sizes>,
    pub(super) judged: Option<Judge>,
    /// The generation whose rules gave a verdict on the response, and that verdict, if the response was inspected.
    pub(super) response: Option<Judge>,
    pub(super) keeping: Keeping,
    /// Whether the response may carry `X-WAF-Hit` and `X-WAF-RuleIDs`: the `expose_waf_debug_headers` that held for the
    /// `Host` of the request. It is set only for a response of the upstream, and is `false` for any other answer.
    pub(super) expose_waf_debug_headers: bool,
}

impl Noted {
    /// The answer `reply`, with the number `id`, for a client that sent no head that passed the check.
    pub(super) fn new(id: String, reply: Reply, client: IpAddr) -> Noted {
        Noted {
            id,
            reply,
            client,
            seen: None,
            via: None,
            body: None,
            judged: None,
            response: None,
            keeping: Keeping::default(),
            expose_waf_debug_headers: false,
        }
    }

    /// Whether the inspection decided something about the request, or could not: a rule blocked it, a rule matched
    /// while the rules only detect, it could not be inspected, or it got no verdict because the inspection was full,
    /// gone or too slow; or whether a policy turned it away. These are the requests whose record a route with
    /// `security` writes. The answer that the request got does not matter: a request that a rule matched is one
    /// whichever status it ends with.
    pub(super) fn security(&self) -> bool {
        self.keeping.stopped
            || self
                .judged
                .into_iter()
                .chain(self.response)
                .any(|judge| !matches!(judge.verdict, Verdict::Allow))
            || self.reply.policy_refused()
    }

    /// The same, for a request whose head passed the check.
    pub(super) fn of(self, head: &Head) -> Noted {
        Noted {
            seen: Some(Seen::of(
                head.method(),
                head.host(),
                head.target(),
                head.upgrade(),
            )),
            ..self
        }
    }
}

/// How a request that goes on to the upstream was let through, for the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Passed {
    /// The rules allowed it.
    Allowed,
    /// A rule matched while the rules only detect. The request goes on like an allowed one; the rule is for the
    /// record. The status of the verdict is not used.
    Detected { rule: i64 },
    /// A route of the generation that serves skipped the inspection.
    Bypassed,
}

/// What the verdict of the driver means for the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Decision {
    Pass(Passed),
    Answer(Reply),
}

/// The answer table. Only `Pass` goes on to the upstream.
pub(super) fn decide(outcome: Outcome) -> Decision {
    match outcome {
        Outcome::Verdict(Verdict::Allow) => Decision::Pass(Passed::Allowed),
        Outcome::Verdict(Verdict::Detected { rule_id, .. }) => {
            Decision::Pass(Passed::Detected { rule: rule_id })
        }
        Outcome::Verdict(Verdict::Block {
            rule_id, status, ..
        }) => Decision::Answer(match status {
            200..=599 => Reply {
                status,
                class: Class::Blocked,
                reason: "blocked by a rule",
                rule: Some(rule_id),
                internal: false,
            },
            _ => Reply {
                rule: Some(rule_id),
                ..Reply::internal(500, "block status out of range")
            },
        }),
        Outcome::Verdict(Verdict::Uninspectable(reason)) => Decision::Answer(match reason {
            Reason::Invalid => Reply::internal(500, "inspection request invalid"),
            Reason::Cancelled => Reply::internal(500, "inspection cancelled"),
            Reason::QueueFull => Reply::failed(503, "inspection queue full"),
            Reason::Unavailable => Reply::failed(503, "inspector unavailable"),
            Reason::WaitDeadline => Reply::failed(503, "inspection wait deadline"),
            Reason::VerdictDeadline => Reply::failed(503, "inspection verdict deadline"),
            Reason::InspectorLost => Reply::failed(503, "inspector lost"),
            Reason::Protocol => Reply::failed(503, "inspector protocol error"),
            Reason::InspectorError { .. } => Reply::failed(503, "inspector error"),
            Reason::NotCreated { .. } => Reply::failed(503, "transaction not created"),
        }),
        Outcome::Refused(refused) => Decision::Answer(match refused {
            Refused::Invalid(why) | Refused::Unsupported(why) => Reply::internal(500, why),
            Refused::Full => Reply::failed(503, "kernel full"),
            Refused::IdsExhausted => Reply::failed(503, "kernel ids exhausted"),
        }),
        Outcome::Unavailable => Decision::Answer(Reply::failed(503, "inspection unavailable")),
    }
}

/// The rules that the record of a request shows: those of the request, and, when its response was inspected, those of
/// the response after them, at most 16 in all (the rest is `more`). What decided the request is not in its list
/// (the record has it as `rule`), so when the response decided and the request was detected, the rule that detected
/// the request is put at the end of the request's. The severity is the heaviest of the two, and the score the one of
/// the decision: the response's when the response decided (it was stopped, or detected), the request's otherwise.
/// `rule` is the rule of the reply, which is the one that decided.
pub(super) fn merged(
    request: Option<Judge>,
    response: Option<Judge>,
    rule: Option<i64>,
) -> Matched {
    let Some(response) =
        response.filter(|judge| !matches!(judge.verdict, Verdict::Uninspectable(_)))
    else {
        return request.map(|judge| judge.matched).unwrap_or_default();
    };
    let Some(request) = request else {
        return response.matched;
    };
    let decided = matches!(
        response.verdict,
        Verdict::Block { .. } | Verdict::Detected { .. }
    );
    let mut ids: Vec<i64> = request.matched.ids().to_vec();
    if decided
        && let Verdict::Detected { rule_id, .. } = request.verdict
        && rule_id > 0
        && !ids.contains(&rule_id)
    {
        ids.push(rule_id);
    }
    let own = rule.filter(|_| decided);
    ids.extend(response.matched.ids().iter().filter(|&&id| Some(id) != own));
    let more = request.matched.more || response.matched.more || ids.len() > MAX_IDS;
    ids.truncate(MAX_IDS);
    let mut all = [0; MAX_IDS];
    all[..ids.len()].copy_from_slice(&ids);
    Matched {
        count: u8::try_from(ids.len()).unwrap_or(u8::MAX),
        ids: all,
        more,
        severity: request.matched.severity.min(response.matched.severity),
        score: if decided {
            response.matched.score
        } else {
            request.matched.score
        },
    }
}

/// The most rule numbers that a record lists.
const MAX_IDS: usize = 16;

/// What the verdict on a response comes to.
pub(super) enum Responded {
    /// The response goes on.
    Pass,
    /// The response goes on, and a rule found something in it (the rules only detect, or the route does).
    Detected(i64),
    /// The response is not sent: this is the answer.
    Answer(Reply),
    /// The response could not be inspected. It is answered with 503 on a route that blocks, and goes on on one that
    /// only detects.
    Failed(Reply),
}

/// The answer table for a response. `mode` is the `inspect_response` of its route, `Block` or `Detect`: a route that
/// only detects never stops a response, whatever the rules say, and one that blocks answers with the status of the rule.
pub(super) fn decide_response(outcome: Outcome, mode: ResponseMode) -> Responded {
    let failed = |internal| {
        Responded::Failed(if internal {
            Reply::internal(500, "response inspection request invalid")
        } else {
            Reply::failed(503, "response inspection failed")
        })
    };
    match outcome {
        Outcome::Verdict(Verdict::Allow) => Responded::Pass,
        Outcome::Verdict(Verdict::Detected { rule_id, .. }) => Responded::Detected(rule_id),
        Outcome::Verdict(Verdict::Block {
            rule_id, status, ..
        }) => match (mode, status) {
            (ResponseMode::Detect, _) => Responded::Detected(rule_id),
            (_, 200..=599) => Responded::Answer(Reply::response_blocked(status, rule_id)),
            _ => Responded::Answer(Reply {
                rule: Some(rule_id),
                ..Reply::internal(500, "block status out of range")
            }),
        },
        Outcome::Verdict(Verdict::Uninspectable(Reason::Invalid)) => failed(true),
        Outcome::Refused(Refused::Invalid(_)) => failed(true),
        Outcome::Verdict(Verdict::Uninspectable(_))
        | Outcome::Refused(_)
        | Outcome::Unavailable => failed(false),
    }
}

/// The whole answer of a listener that redirects to https to a request it does not redirect, as it is written to the
/// socket (like the answers of `head::Reject`), with the number `id` of the request.
pub(super) fn not_redirected(id: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 404 Not Found\r\nX-Request-ID: {id}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

/// The whole answer of a listener that redirects to https to a request that the policy turns away, as it is written to
/// the socket (like the answers of `head::Reject`), with the number `id` of the request: 403, or 429 with the seconds
/// to wait in `Retry-After`.
pub(super) fn turned_away(refusal: Refusal, id: &str) -> Vec<u8> {
    let status = match refusal {
        Refusal::Access | Refusal::Reputation => "403 Forbidden",
        Refusal::RateLimit(_) => "429 Too Many Requests",
    };
    let wait = refusal
        .retry_after()
        .map(|seconds| format!("Retry-After: {seconds}\r\n"))
        .unwrap_or_default();
    format!(
        "HTTP/1.1 {status}\r\n{wait}X-Request-ID: {id}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

/// The whole answer of a listener that redirects to https, as it is written to the socket: 308 to the name and the
/// target of the request at `https_port`, which is left out of the address if it is 443. `name` is a name that the
/// request's `Host` held, in lowercase; `target` is the origin-form target that the head check passed, so it starts
/// with `/`, which keeps the address on the host of the name, and holds no byte that ends a line. `id` is the number
/// of the request.
pub(super) fn redirect(name: &str, https_port: u16, target: &[u8], id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(190 + name.len() + target.len());
    out.extend_from_slice(b"HTTP/1.1 308 Permanent Redirect\r\nLocation: https://");
    out.extend_from_slice(name.as_bytes());
    if https_port != 443 {
        out.push(b':');
        out.extend_from_slice(https_port.to_string().as_bytes());
    }
    out.extend_from_slice(target);
    out.extend_from_slice(b"\r\nX-Request-ID: ");
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    out
}

/// An answer with an empty body. 204 and 304 carry no `Content-Length`.
pub(super) fn answer(status: u16) -> Response<Out> {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = Response::new(Out::Empty);
    *response.status_mut() = status;
    if status != StatusCode::NO_CONTENT && status != StatusCode::NOT_MODIFIED {
        response
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    }
    response
}

/// An answer with an empty body that tells the client in `Retry-After` to wait `seconds`.
pub(super) fn answer_after(status: u16, seconds: u32) -> Response<Out> {
    let mut response = answer(status);
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(seconds));
    response
}

/// The `200` answer to the challenge of the CA: `body` as `text/plain`. The answer to a `HEAD` has no body and the
/// length that the body would have.
pub(super) fn text(body: Bytes, head_only: bool) -> Response<Out> {
    let length = HeaderValue::from(body.len());
    let mut response = if head_only {
        Response::new(Out::Empty)
    } else {
        Response::new(Out::Bytes(Some(body)))
    };
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    headers.insert(CONTENT_LENGTH, length);
    response
}

/// Makes the response the last one of its connection: hyper closes the connection after it.
pub(super) fn close_after<B>(response: &mut Response<B>) {
    response
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
}

mod body;

pub(super) use self::body::with_body;

#[cfg(test)]
mod tests;
