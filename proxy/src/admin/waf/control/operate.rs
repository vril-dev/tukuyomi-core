//! The orders of the client of the control socket that act on one server of an upstream group of the proxy: `drain`,
//! `weight` and `clear` (`run::control` has the lines and what the answers say). An order names the server by its group,
//! its place in the group and its address, and the number of readings of the configuration file again that had replaced
//! the configuration in the answer that the client read the server from; it sets an absolute value, so that it may be
//! sent again. It is sent once, but for one case: a proxy that takes the connection and closes it without reading the
//! line has no place for it (it serves 4 connections at once), nothing was done, and the order is sent again once, after
//! 250 ms. Any other end is not asked again, for the order may have been done.
//!
//! A line is an answer of the proxy when it is `{"result":"done","replaced":..}`, `{"result":"refused","reason":..}` with
//! `configuration changed`, `server changed` or `unknown group`, or `{"result":"busy","reason":..}` with `starting`,
//! `too many orders`, `stopping` or `no answer` (the proxy gave up waiting for its main loop, and does not do the
//! order after that). `{"result":"error","reason":..}` with `malformed request` or `unknown op` is what a proxy
//! that does not know the order says to a line that the client made right (`Ordered::Older`: a proxy of an older
//! version does not read the keys of the orders, and says `malformed request` before it looks at the op). A line that
//! is any other, a connection that cannot be made, and no line in time are `Ordered::Unknown`: what became of the order
//! is not known, and so is it after a `busy` answer, whatever its word is. A client that gives up before the proxy does
//! (its wait is counted from the moment it sent the line, the wait of the proxy from the moment it read it) leaves an
//! order that the proxy may still do, which is why an end with no line in time is not asked again.

use std::net::SocketAddr;
use std::thread::sleep;

use serde::Deserialize;
use serde_json::json;

use super::{ASK_AGAIN, Control, Heard};

/// The server that an order is for, as an answer about the groups showed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    /// The place of the server in its group: 0 to 63.
    pub index: u8,
    pub address: SocketAddr,
    /// The readings of the configuration file again that had replaced the configuration then.
    pub replaced: u64,
}

/// Why the proxy did nothing for an order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The configuration in force is not the one that the client saw.
    Configuration,
    /// The configuration in force has no group of the name.
    Group,
    /// The group has no server at that place with that address.
    Server,
}

impl Refusal {
    /// The words of the proxy for it.
    pub fn words(self) -> &'static str {
        match self {
            Refusal::Configuration => "configuration changed",
            Refusal::Group => "unknown group",
            Refusal::Server => "server changed",
        }
    }
}

/// What an order found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ordered {
    /// It was done; the configuration had been replaced this many times.
    Done { replaced: u64 },
    /// Nothing was done.
    Refused(Refusal),
    /// The proxy does not know the order: it is of an older version.
    Older,
    /// The proxy had no place for the order twice, and did not read it: nothing was done.
    NoPlace,
    /// What became of the order is not known: the proxy could not be reached, did not answer in time, said `busy`,
    /// or sent a line that is not an answer.
    Unknown,
}

#[derive(Deserialize)]
struct OrderedLine {
    result: String,
    reason: Option<String>,
    replaced: Option<u64>,
}

/// What a line of the proxy says of an order.
fn ordered_of(line: &[u8]) -> Ordered {
    let Ok(line) = serde_json::from_slice::<OrderedLine>(line) else {
        return Ordered::Unknown;
    };
    match (line.result.as_str(), line.reason.as_deref(), line.replaced) {
        ("done", None, Some(replaced)) => Ordered::Done { replaced },
        ("refused", Some("configuration changed"), None) => {
            Ordered::Refused(Refusal::Configuration)
        }
        ("refused", Some("unknown group"), None) => Ordered::Refused(Refusal::Group),
        ("refused", Some("server changed"), None) => Ordered::Refused(Refusal::Server),
        ("error", Some("malformed request" | "unknown op"), None) => Ordered::Older,
        // A `busy` answer, whatever its reason is, and a line that is none of the proxy's.
        _ => Ordered::Unknown,
    }
}

impl Control {
    /// Orders the proxy to drain (`true`) the server `target` of the group `group` (the form of the name of a group),
    /// or to take the drain away.
    pub fn drain(&self, group: &str, target: Target, drain: bool) -> Ordered {
        let mut line = Control::line("drain", group, target);
        line["drain"] = drain.into();
        self.order(&line.to_string())
    }

    /// Orders the proxy to set the weight of the server `target` of the group `group` to `weight` (1 to 100), or, for
    /// `None`, to take away the weight that was set.
    pub fn weight(&self, group: &str, target: Target, weight: Option<u8>) -> Ordered {
        let mut line = Control::line("weight", group, target);
        line["weight"] = weight.into();
        self.order(&line.to_string())
    }

    /// Orders the proxy to clear the failures that count against the server `target` of the group `group`.
    pub fn clear(&self, group: &str, target: Target) -> Ordered {
        self.order(&Control::line("clear", group, target).to_string())
    }

    /// The line of the order `op` for `target`, as an object; the key that the op has besides is for the caller to set.
    fn line(op: &str, group: &str, target: Target) -> serde_json::Value {
        json!({
            "op": op,
            "group": group,
            "index": target.index,
            "address": target.address.to_string(),
            "replaced": target.replaced,
        })
    }

    /// Sends the order `line`, and again once after `ASK_AGAIN` if the proxy had no place for it.
    fn order(&self, line: &str) -> Ordered {
        let request = format!("{line}\n");
        let mut heard = self.ask(&request, self.ask_wait);
        if matches!(heard, Heard::Closed) {
            sleep(ASK_AGAIN);
            heard = self.ask(&request, self.ask_wait);
        }
        match heard {
            Heard::Line(line) => ordered_of(&line),
            Heard::Closed => Ordered::NoPlace,
            Heard::Nothing => Ordered::Unknown,
        }
    }
}

#[cfg(test)]
mod tests;
