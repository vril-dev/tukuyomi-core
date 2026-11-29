//! The orders of the control socket that act on one server of an upstream group (`drain`, `weight` and `clear`): what
//! such a line asks for, the order that the main loop is handed, how it ended, and the record line of each end.

use std::net::SocketAddr;

use tokio::sync::oneshot;

use super::answer::Answer;
use super::order::GroupName;
use crate::forward::group::Change;
use crate::log::Log;

/// What a line of `drain`, `weight` or `clear` asks for: what to do to the server of the group `group` that is at place
/// `index` of it with the address `address`, if the configuration is the one that the client saw, which has been
/// replaced `replaced` times since the proxy started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::run) struct Operation {
    pub(in crate::run) group: GroupName,
    pub(in crate::run) index: usize,
    pub(in crate::run) address: SocketAddr,
    pub(in crate::run) replaced: u64,
    pub(in crate::run) change: Change,
}

/// An operation, and where its answer goes.
pub(in crate::run) struct OperateOrder {
    operation: Operation,
    reply: oneshot::Sender<Answer>,
}

impl OperateOrder {
    pub(in crate::run) fn new(
        operation: Operation,
        reply: oneshot::Sender<Answer>,
    ) -> OperateOrder {
        OperateOrder { operation, reply }
    }

    pub(in crate::run) fn operation(&self) -> Operation {
        self.operation
    }

    /// Whether nobody waits for the answer any more: the connection gave up or went away.
    pub(in crate::run) fn abandoned(&self) -> bool {
        self.reply.is_closed()
    }

    /// Answers the client, and writes the record line of the order.
    pub(in crate::run) fn finish(self, operated: Operated, log: &Log) {
        log.line(&record_line(&self.operation, &operated.outcome()));
        let _ = self.reply.send(Answer::Operated(operated));
    }

    /// Writes the record line of an order that nobody waits for, which is not done.
    pub(in crate::run) fn dropped(self, log: &Log) {
        log.line(&record_line(&self.operation, "dropped"));
    }
}

/// How an operation ended.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::run) enum Operated {
    /// It was done; the configuration has been replaced this many times.
    Done(u64),
    /// Nothing was done, for the reason: `configuration changed`, `unknown group` or `server changed`.
    Refused(&'static str),
    /// The order was not taken, or its end was not waited for; the word says why. An order that was waited for in
    /// vain is not done afterwards (`dropped`), but the main loop may have done it just as the wait ended.
    Busy(&'static str),
}

impl Operated {
    /// The line of JSON with its line feed. Every value is a fixed word or a number.
    pub(super) fn line(&self) -> String {
        match self {
            Operated::Done(replaced) => {
                format!("{{\"result\":\"done\",\"replaced\":{replaced}}}\n")
            }
            Operated::Refused(reason) => {
                format!("{{\"result\":\"refused\",\"reason\":\"{reason}\"}}\n")
            }
            Operated::Busy(reason) => format!("{{\"result\":\"busy\",\"reason\":\"{reason}\"}}\n"),
        }
    }

    /// What the record line says of the end.
    pub(super) fn outcome(&self) -> String {
        match self {
            Operated::Done(_) => "done".to_owned(),
            Operated::Refused(reason) => format!("refused {reason}"),
            Operated::Busy(reason) => format!("busy {reason}"),
        }
    }
}

/// The record line of an operation that ended as `outcome` says.
pub(super) fn record_line(operation: &Operation, outcome: &str) -> String {
    let Operation {
        group,
        index,
        address,
        change,
        ..
    } = operation;
    let place = format!("upstream {} server {index} {address}", group.as_str());
    match change {
        Change::Drain(true) => format!("control: drain {place}: on ({outcome})"),
        Change::Drain(false) => format!("control: drain {place}: off ({outcome})"),
        Change::Weight(Some(weight)) => {
            format!("control: weight {place}: {} ({outcome})", weight.get())
        }
        Change::Weight(None) => format!("control: weight {place}: none ({outcome})"),
        Change::Clear => format!("control: clear {place}: ({outcome})"),
    }
}
