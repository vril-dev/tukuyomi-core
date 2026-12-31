//! The inspection of the response of the upstream, for a route with `inspect_response`.
//!
//! What it needs is taken before the request goes to the upstream (`reserve`): a place in the queue of the responses,
//! the byte budget for the bytes that are held and for the kernel's copy of them, and a way to the driver, so that the
//! response can still be handed over when a stop has closed the way for the requests that come after it. Without them
//! the request does not go on (503) on a route that blocks, and goes on without the inspection on one that only
//! detects, so that an application never runs a request whose response cannot be looked at. They are given back at
//! once when the response is not to be inspected, the place in the queue when the verdict is taken, however slowly the
//! client reads after it, and the budget of the held bytes with the last of them, when it has been written.
//!
//! When the head of the response is there (`inspect`) it is told whether the response is to be inspected: its status
//! and type, and whether it is coded, say so (`skipped`). If it is, the first bytes of the body, as many as
//! `inspect_response_body`, are read from the upstream before the head is sent, for `inspect_response_wait` at the
//! most (a route that blocks waits for the first byte until the time of the request is up), and the response is
//! inspected: the rest of the body goes on behind them as it comes. A head that is larger than the inspector takes is
//! cut for it (`head_of`); the client gets the head as it is. A response that the rules stop is not sent: the answer is
//! the one of the rule (`decide_response`), the response of the upstream is dropped and with it the connection to the
//! upstream. A response whose inspection fails is answered with 503, unless the route only detects, which passes it
//! on. Every stage ends within the request time, so a response that is judged late cannot outlast it; the time that the
//! upstream is silent restarts when the response goes on.

use std::sync::mpsc::SyncSender;

use bytes::{Bytes, BytesMut};
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING};
use http::{HeaderMap, Response, StatusCode};
use http_body::Body;
use http_body_util::BodyExt;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Instant, timeout_at};
use tukuyomi_kernel::{Engine, Verdict, limits};

use super::{Conn, stage};
use crate::config::ResponseMode;
use crate::forward::origin::OriginBody;
use crate::inbound::answer::{Responded, Stop, decide_response};
use crate::inspect::driver::{Answer, BodyHold, Hold, InspectResp, Msg, Outcome};
use crate::log::counters::RESPONSE_RESULTS;

/// What the inspection of a response takes before the request goes to the upstream.
pub(super) struct Reserved {
    mode: ResponseMode,
    /// The place in the queue of the responses.
    place: OwnedSemaphorePermit,
    /// The budget of the bytes that are held, and of the kernel's copy of them.
    held: OwnedSemaphorePermit,
    copy: OwnedSemaphorePermit,
    /// The way to the driver for the ticket of the response. It is taken while the request still has its own, so a
    /// stop that closes the handle does not leave a response that is under way without one; it is dropped when the
    /// ticket is sent, or when the response is not inspected.
    way: SyncSender<Msg>,
}

/// The first bytes of a response, that were inspected, and what came with them that was not.
pub(super) struct Inspected {
    pub(super) response: Response<OriginBody>,
    /// The bytes that were held: they are sent first, then `behind`, then the rest of the body. `None` when the
    /// response was not inspected, or had no body.
    pub(super) held: Option<(std::sync::Arc<BodyHold>, Bytes)>,
    /// A rule found something in the response, and it was passed on all the same.
    pub(super) detected: Option<i64>,
    /// The response was not inspected although the route asks for it, and the route only detects.
    pub(super) unjudged: bool,
}

impl Inspected {
    fn plain(response: Response<OriginBody>) -> Inspected {
        Inspected {
            response,
            held: None,
            detected: None,
            unjudged: false,
        }
    }
}

/// Why a response is not inspected, from its head: the word that counts it, or `None`.
fn skipped(head_request: bool, status: StatusCode, fields: &HeaderMap) -> Option<&'static str> {
    // A response with no body. A 206 has one, which is read like any other: the bytes that the client gets are the
    // bytes that the rules see.
    if head_request || matches!(status.as_u16(), 100..=199 | 204 | 205 | 304) {
        return Some("skipped_status");
    }
    // `identity` is no coding.
    if fields.get_all(CONTENT_ENCODING).iter().any(|coding| {
        !coding
            .as_bytes()
            .trim_ascii()
            .eq_ignore_ascii_case(b"identity")
    }) {
        return Some("skipped_encoding");
    }
    if fields
        .get(CONTENT_LENGTH)
        .is_some_and(|length| length.as_bytes() == b"0")
    {
        return Some("skipped_empty");
    }
    let mut types = fields.get_all(CONTENT_TYPE).iter();
    let essence = match (types.next(), types.next()) {
        (Some(one), None) => one
            .as_bytes()
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii(),
        _ => return Some("skipped_type"),
    };
    (!limits::response_type(essence)).then_some("skipped_type")
}

/// The fields of the head as the inspector takes them, and whether they had to be cut: a head that is larger than the
/// protocol takes (`limits::HEADERS` fields, a name of `limits::HEADER_NAME` bytes, a value of `limits::HEADER_VALUE`,
/// `limits::HEADER_TOTAL` in all) is not left out of the inspection, because a client or an application could make
/// it so. A value is cut at its limit and a field with a longer name is left out; then the fields that carry the type,
/// the length and the coding of the body keep their place and the others are taken in order as long as there is room.
/// What the client gets is the head of the upstream.
fn head_of(fields: &HeaderMap) -> (Vec<(Bytes, Bytes)>, bool) {
    let mut cut = false;
    let mut all = Vec::with_capacity(fields.len().min(limits::HEADERS));
    for (name, value) in fields {
        let (name, value) = (name.as_str().as_bytes(), value.as_bytes());
        if name.len() > limits::HEADER_NAME {
            cut = true;
            continue;
        }
        let kept = &value[..value.len().min(limits::HEADER_VALUE)];
        cut |= kept.len() != value.len();
        let essential = [
            CONTENT_TYPE,
            CONTENT_LENGTH,
            CONTENT_ENCODING,
            TRANSFER_ENCODING,
        ]
        .iter()
        .any(|known| known.as_str().as_bytes() == name);
        all.push((name, kept, essential));
    }
    let mut room = (limits::HEADERS, limits::HEADER_TOTAL);
    let mut take = |name: &[u8], value: &[u8]| {
        let size = name.len() + value.len();
        let fits = room.0 > 0 && size <= room.1;
        if fits {
            room = (room.0 - 1, room.1 - size);
        }
        fits
    };
    // The essential fields first, so that the others cannot crowd them out; the order of the head stays.
    let mut keep: Vec<bool> = all
        .iter()
        .map(|&(name, value, essential)| essential && take(name, value))
        .collect();
    for (kept, &(name, value, essential)) in keep.iter_mut().zip(&all) {
        if !essential {
            *kept = take(name, value);
        }
    }
    cut |= keep.iter().any(|kept| !kept);
    let head = all
        .iter()
        .zip(&keep)
        .filter(|&(_, &kept)| kept)
        .map(|(&(name, value, _), _)| (Bytes::copy_from_slice(name), Bytes::copy_from_slice(value)))
        .collect();
    (head, cut)
}

/// The first bytes of a response and the share of the byte budget that they use. The budget is returned when the last
/// of the bytes has been dropped, which is when it has been written to the client or the response has been given up.
struct Counted {
    bytes: BytesMut,
    _budget: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Counted {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// The place in the list of the counters of `word`; the words are those of `RESPONSE_RESULTS`.
fn counted(word: &str) -> &str {
    debug_assert!(RESPONSE_RESULTS.contains(&word));
    word
}

impl Conn {
    /// Takes what the inspection of the response needs, if the route asks for it and the request is one whose response
    /// is to be looked at: not one that a route of the generation lets through without inspection (the routes for the
    /// screens of the admin process, say), and not a HEAD, which has no body. `Ok(None)` is that nothing is taken.
    pub(super) fn reserve(
        &self,
        mode: ResponseMode,
        engine: Engine,
        bypass: bool,
        way: Option<SyncSender<Msg>>,
    ) -> Result<Option<Reserved>, Stop> {
        if mode == ResponseMode::Off {
            return Ok(None);
        }
        let counters = &self.ctx.shared.counters;
        if bypass {
            counters.add_response(counted("skipped_bypass"));
            return Ok(None);
        }
        if self.head.method() == b"HEAD" {
            counters.add_response(counted("skipped_status"));
            return Ok(None);
        }
        match (self.take_for_response(mode, engine, way), mode) {
            (Ok(reserved), _) => Ok(Some(reserved)),
            (Err(_), ResponseMode::Detect) => {
                // A route that only detects never turns a request away for it.
                counters.add_response(counted("skipped_busy"));
                Ok(None)
            }
            (Err(stop), _) => Err(stop),
        }
    }

    fn take_for_response(
        &self,
        mode: ResponseMode,
        engine: Engine,
        way: Option<SyncSender<Msg>>,
    ) -> Result<Reserved, Stop> {
        let n = self.ctx.setup.cfg.inspect_response_body;
        let way = way.ok_or_else(|| super::Reply::failed(503, "inspection queue closed"))?;
        let place = self
            .ctx
            .shared
            .gates
            .of(engine)
            .response
            .clone()
            .try_acquire_owned()
            .map_err(|_| super::Reply::failed(503, "no response inspection permit"))?;
        let held = self.take(n)?;
        let copy = self.take(n)?;
        Ok(Reserved {
            mode,
            place,
            held,
            copy,
            way,
        })
    }

    /// The response of the upstream, inspected when it is to be: the first bytes of its body are waited for from now,
    /// when its head is there.
    pub(super) async fn inspect(
        &self,
        engine: Engine,
        mut response: Response<OriginBody>,
        reserved: Reserved,
    ) -> Result<Inspected, Stop> {
        let counters = &self.ctx.shared.counters;
        let cfg = &self.ctx.setup.cfg;
        let Reserved {
            mode,
            place,
            held,
            copy,
            way,
        } = reserved;
        let head_request = self.head.method() == b"HEAD";
        if let Some(word) = skipped(head_request, response.status(), response.headers()) {
            counters.add_response(counted(word));
            return Ok(Inspected::plain(response));
        }
        let n = cfg.inspect_response_body;
        let by = stage(Instant::now(), cfg.inspect_response_wait, self.request_by);
        // A route that blocks does not let through a response of which it has seen no byte: it waits for the first byte
        // as long as the request may last, as it waits for the head. A route that only detects does not wait longer.
        let first_by = if mode == ResponseMode::Block {
            self.request_by
        } else {
            by
        };
        let mut data = BytesMut::with_capacity(n.min(8192));
        let mut behind = Bytes::new();
        let mut ended = false;
        while data.len() < n {
            let limit = if data.is_empty() { first_by } else { by };
            match timeout_at(limit, response.body_mut().frame()).await {
                Err(_) => break,
                Ok(None) => {
                    ended = true;
                    break;
                }
                // The upstream failed after it sent its head: the response is not there to be sent, and no byte of it
                // has gone to the client.
                Ok(Some(Err(_))) => {
                    return Err(Stop::Upstream(super::Reply::failed(
                        502,
                        "response ended before it was inspected",
                    )));
                }
                Ok(Some(Ok(frame))) => {
                    if let Ok(mut bytes) = frame.into_data() {
                        let room = n - data.len();
                        let first = bytes.split_to(room.min(bytes.len()));
                        data.extend_from_slice(&first);
                        behind = bytes;
                    }
                }
            }
        }
        // A body that ended with the first bytes has none behind them.
        let cut = !ended && !(response.body().is_end_stream() && behind.is_empty());
        if data.is_empty() {
            // Nothing was held: the body is empty, or the upstream was silent for as long as it may be.
            if !ended && mode == ResponseMode::Block {
                counters.add_response(counted("failed"));
                counters.add_response_unanswered("body_wait");
                return Err(Stop::Reply(super::Reply::failed(
                    503,
                    "request time used up",
                )));
            }
            counters.add_response(counted(if ended {
                "skipped_empty"
            } else {
                "skipped_wait"
            }));
            return Ok(Inspected {
                held: None,
                ..Inspected::plain(response)
            });
        }
        // The bytes carry their share of the budget: it goes back when the last of them has been written.
        let first = std::sync::Arc::new(BodyHold::counted(Bytes::from_owner(Counted {
            bytes: data,
            _budget: held,
        })));
        let resp = self.response_of(&response, first.clone(), cut);
        let answer = match self
            .ask_response(engine, resp, Hold::new(place, copy), way)
            .await
        {
            Ok(answer) => answer,
            Err(stop) => return self.unjudged(mode, stop, response, first, behind),
        };
        let Answer { outcome, by: judge } = answer;
        *self
            .response
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = judge;
        if cut {
            counters.responses_cut.add();
        }
        match decide_response(outcome, mode) {
            Responded::Pass => {
                counters.add_response(counted("allowed"));
                Ok(self.go_on(response, first, behind, None))
            }
            Responded::Detected(rule) => {
                counters.add_response(counted("detected"));
                Ok(self.go_on(response, first, behind, Some(rule)))
            }
            Responded::Answer(reply) => {
                counters.add_response(counted("blocked"));
                Err(Stop::Reply(reply))
            }
            Responded::Failed(reply) => {
                match outcome {
                    Outcome::Verdict(Verdict::Uninspectable(reason)) => {
                        counters.add_response_uninspectable(reason);
                    }
                    Outcome::Refused(_) => counters.add_response_unanswered("refused"),
                    Outcome::Unavailable => counters.add_response_unanswered("unavailable"),
                    Outcome::Verdict(_) => {}
                }
                counters.add_response(counted("failed"));
                if mode == ResponseMode::Detect {
                    let mut passed = self.go_on(response, first, behind, None);
                    passed.unjudged = true;
                    Ok(passed)
                } else {
                    Err(Stop::Reply(reply))
                }
            }
        }
    }

    /// The ticket could not be sent or got no answer in time: the same as an inspection that failed.
    fn unjudged(
        &self,
        mode: ResponseMode,
        stop: Stop,
        response: Response<OriginBody>,
        first: std::sync::Arc<BodyHold>,
        behind: Bytes,
    ) -> Result<Inspected, Stop> {
        self.ctx.shared.counters.add_response(counted("failed"));
        self.ctx
            .shared
            .counters
            .add_response_unanswered("no_answer");
        if mode == ResponseMode::Detect {
            let mut passed = self.go_on(response, first, behind, None);
            passed.unjudged = true;
            return Ok(passed);
        }
        Err(stop)
    }

    /// The response goes on: the upstream may be silent for `response_idle` from now, as the time that it was held and
    /// judged is not its silence.
    fn go_on(
        &self,
        mut response: Response<OriginBody>,
        first: std::sync::Arc<BodyHold>,
        behind: Bytes,
        detected: Option<i64>,
    ) -> Inspected {
        response.body_mut().stream(self.ctx.setup.cfg.response_idle);
        Inspected {
            response,
            held: Some((first, behind)),
            detected,
            unjudged: false,
        }
    }

    /// What the inspection is told of the response: the request that it answers, as the method, the path, the protocol
    /// and the `Host`, and the head and the first bytes of the response.
    fn response_of(
        &self,
        response: &Response<OriginBody>,
        body: std::sync::Arc<BodyHold>,
        cut: bool,
    ) -> InspectResp {
        let (headers, head_cut) = head_of(response.headers());
        if head_cut {
            self.ctx.shared.counters.responses_head_cut.add();
        }
        let target = self.head.target();
        let path = target.split(|&b| b == b'?').next().unwrap_or_default();
        InspectResp {
            client: self.client,
            server: self.local,
            method: Bytes::copy_from_slice(self.head.method()),
            path: Bytes::copy_from_slice(path),
            host: Bytes::copy_from_slice(self.head.host().unwrap_or_default()),
            proto: self.head.proto(),
            status: response.status().as_u16(),
            resp_proto: if response.version() == http::Version::HTTP_10 {
                b"HTTP/1.0"
            } else {
                b"HTTP/1.1"
            },
            headers,
            body,
            cut,
        }
    }
}

#[cfg(test)]
mod tests;
