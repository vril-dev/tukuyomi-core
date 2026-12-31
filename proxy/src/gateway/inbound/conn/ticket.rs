//! How a request is let through: at once, by a route of the generation that serves, or by the verdict of the
//! inspection driver, to which the request is handed over on a ticket.

use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, PoisonError};

use bytes::Bytes;
use tokio::sync::oneshot;
use tokio::time::{Instant, timeout_at};
use tukuyomi_kernel::{Engine, Verdict};

use super::{Conn, Scheme, stage};
use crate::config::CaptureMode;
use crate::inbound::answer::{Decision, Passed, Reply, Stop, decide};
use crate::inspect::driver::{
    Answer, BodyHold, Hold, InspectReq, InspectResp, Judge, Msg, Outcome, Ticket, Work,
};
use crate::log::capture::{Captures, Judged};

impl Conn {
    /// The request is let through at once by a route of the generation that serves: no ticket will be sent, so the
    /// way to the driver is let go as it is after a ticket. The route is looked up before the body is read, so that
    /// a request under a route does not depend on the inspection, and a body that is longer than the bytes that
    /// are inspected is not held.
    pub(super) fn bypassed(&self) -> Passed {
        drop(
            self.ingress
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        Passed::Bypassed
    }

    /// The queue of the copies, if the request is copied when a rule blocks or detects it: the route says `judged`, or
    /// says nothing and `capture.requests` does, and the configuration has `capture`.
    pub(super) fn capturing(&self, route: Option<CaptureMode>) -> Option<&Captures> {
        let mode = self.ctx.setup.capture.for_route(route);
        self.ctx
            .shared
            .captures
            .as_ref()
            .filter(|_| mode == CaptureMode::Judged)
    }

    /// Hands the request to the driver, for the engine of the group it goes to, and waits for the verdict. `cut` tells
    /// that the body goes on after the bytes in `body`. `Ok` is how the request is let through (an `Allow` or a
    /// `Detected`); everything else is the answer to give. With `captures`, the fields are kept before they go to the
    /// driver, and the request is copied into the queue as soon as the verdict says that a rule blocked it or matched
    /// it while the rules only detect (see `capture`), before the answer is decided.
    pub(super) async fn ask(
        &self,
        engine: Engine,
        headers: Vec<(Bytes, Bytes)>,
        field_bytes: usize,
        body: &Arc<BodyHold>,
        cut: bool,
        captures: Option<&Captures>,
    ) -> Result<Passed, Stop> {
        let permit = self
            .ctx
            .shared
            .gates
            .of(engine)
            .inspect
            .clone()
            .try_acquire_owned()
            .map_err(|_| Reply::failed(503, "no inspection permit"))?;
        let copy = self.take(body.bytes.len().saturating_add(field_bytes))?;
        let seen = captures.map(|_| headers.clone());
        let (reply, verdict) = oneshot::channel();
        let ticket = Ticket {
            engine,
            work: Work::Request(InspectReq {
                client: self.client,
                server: self.local,
                method: Bytes::copy_from_slice(self.head.method()),
                uri: Bytes::copy_from_slice(self.head.target()),
                headers,
                body: body.clone(),
                cut,
                proto: self.head.proto(),
            }),
            reply,
            hold: Hold::new(permit, copy),
        };
        let sender = self
            .ingress
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        hand_over(sender, ticket)?;
        let by = stage(
            Instant::now(),
            self.ctx.setup.cfg.inspect_wait,
            self.request_by,
        );
        let Answer { outcome, by } = match timeout_at(by, verdict).await {
            Err(_) => return Err(Reply::failed(503, "inspection wait expired").into()),
            Ok(Err(_)) => return Err(Reply::failed(503, "inspection driver gone").into()),
            Ok(Ok(answer)) => answer,
        };
        if let (Some(captures), Some(headers)) = (captures, &seen) {
            self.capture(captures, headers, body, cut, outcome, by);
        }
        *self.judged.lock().unwrap_or_else(PoisonError::into_inner) = by;
        match decide(outcome) {
            Decision::Pass(passed) => Ok(passed),
            Decision::Answer(reply) => Err(reply.into()),
        }
    }

    /// Hands the response of the upstream to the driver, for the engine of the group of its route, and waits for the
    /// verdict. `hold` is the permit of the queue of the responses and the byte budget of the kernel's copy, which
    /// were taken before the request was sent, and `way` the way to the driver. The answer is the one of the driver,
    /// whatever it came to; `Err` is that the ticket could not be sent or got no answer in time.
    pub(super) async fn ask_response(
        &self,
        engine: Engine,
        resp: InspectResp,
        hold: Hold,
        way: SyncSender<Msg>,
    ) -> Result<Answer, Stop> {
        let by = stage(
            Instant::now(),
            self.ctx.setup.cfg.inspect_wait,
            self.request_by,
        );
        // The kernel never holds a response in every slot, so a request of another route finds one that is free. The
        // wait is part of the time that the inspection may take.
        let run = match timeout_at(
            by,
            self.ctx
                .shared
                .gates
                .of(engine)
                .response_run
                .clone()
                .acquire_owned(),
        )
        .await
        {
            Ok(Ok(run)) => run,
            Ok(Err(_)) => return Err(Reply::failed(503, "inspection driver gone").into()),
            Err(_) => return Err(Reply::failed(503, "inspection wait expired").into()),
        };
        let (reply, verdict) = oneshot::channel();
        let ticket = Ticket {
            engine,
            work: Work::Response(resp),
            reply,
            hold,
        };
        // The way to the driver of the request was dropped when its ticket was sent; this response has one of its own,
        // that was taken before (see `reserve`), because a stop that has begun gives none to the requests that come
        // after it. It is dropped as soon as the ticket is sent.
        hand_over(Some(way), ticket)?;
        let answer = match timeout_at(by, verdict).await {
            Err(_) => Err(Reply::failed(503, "inspection wait expired").into()),
            Ok(Err(_)) => Err(Reply::failed(503, "inspection driver gone").into()),
            Ok(Ok(answer)) => Ok(answer),
        };
        drop(run);
        answer
    }

    /// Copies the request into the queue if the verdict is that a rule blocked it (whatever its status), or matched it
    /// while the rules only detect. The request is what the rules saw: its fields as `represent` built them, and its
    /// inspected body.
    fn capture(
        &self,
        captures: &Captures,
        headers: &[(Bytes, Bytes)],
        body: &BodyHold,
        cut: bool,
        outcome: Outcome,
        by: Option<Judge>,
    ) {
        let (verdict, rule) = match outcome {
            Outcome::Verdict(Verdict::Block { rule_id, .. }) => ("block", rule_id),
            Outcome::Verdict(Verdict::Detected { rule_id, .. }) => ("detect", rule_id),
            _ => return,
        };
        let Some(judge) = by else {
            return;
        };
        captures.offer(&Judged {
            id: &self.request,
            conn: self.id,
            listener: self.listener,
            proto: self.proto,
            tls: matches!(self.scheme, Scheme::Https(_)),
            client: self.client.ip(),
            verdict,
            rule,
            matched: judge.matched,
            mode: judge.mode.name(),
            engine: judge.engine.name(),
            generation: judge.generation.bytes(),
            method: self.head.method(),
            target: self.head.target(),
            headers,
            body: &body.bytes,
            cut,
            gunzipped: self.head.gzip(),
        });
    }
}

/// Sends the ticket on the way to the driver, which `sender` is the end of, and lets go of it.
fn hand_over(sender: Option<SyncSender<Msg>>, ticket: Ticket) -> Result<(), Stop> {
    let sender = sender.ok_or_else(|| Reply::failed(503, "inspection queue closed"))?;
    match sender.try_send(Msg::Ticket(ticket)) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(_)) => Err(Reply::internal(503, "inspection queue full").into()),
        Err(TrySendError::Disconnected(_)) => {
            Err(Reply::failed(503, "inspection queue closed").into())
        }
    }
}
