//! The routes of the state of the upstream groups and of their servers, which the proxy tells by its control socket
//! (see `waf::control`, which has the questions and the orders and reads the answers; `run::control` is the socket),
//! and the routes that drain a server, set its weight or clear its failures. The state routes only read: nothing is
//! written to the audit log when they answer, but a request that `server` refuses before they run is written to it, as
//! for every route with a credential. All of them work with or without `managed`, for the groups are those of the
//! configuration that the proxy has in force, whichever file it has them from.
//!
//! The routes of the state (a viewer may use both, and so may a request with an API token, as the records and the
//! generations, which show the addresses of the servers as well):
//! - `GET /api/upstreams?page=<n>`: the groups of the configuration in force, 16 to a page (see below);
//! - `GET /api/upstreams/<name>?page=<n>`: the servers of that group, 7 to a page. 404 for a name that does not have
//!   the form of the name of a group, without asking the proxy, and for a group that the configuration in force does
//!   not have.
//!
//! `page` is a whole number from 0 to 63 and is 0 when it is left out; anything else in the query is 400. The answer is
//! 200 with `{"reachable", "older", "proxy"}`. `proxy` is the answer of the proxy as the control socket gives it (the
//! fields that this process knows; see `waf::control`), `null` when it could not be read; `reachable` is false when the
//! proxy cannot be reached or what it says is not an answer (a proxy that has no place for the question is reachable,
//! and `proxy` is `null`); `older` is true when the proxy does not know the question, which is a proxy of an older
//! version (`proxy` is `null`). A request asks the proxy once, and once more after 250 ms when it has no place for the
//! question, for the proxy serves 4 connections at once and the switch of a version is waited for on one of them. Each
//! page says which configuration it was read from (`config`, `managed`, `replaced` and `uptime_ms`), and pages are
//! never put together: a reading of the configuration between two pages may change the groups and the servers.
//!
//! The routes that act on one server (an operator may use them, and so may a request with an API token, as the switch
//! of the rules; a body is JSON with exactly the keys of its route, all of them there):
//! - `POST /api/upstreams/<name>/drain` with `{"index", "address", "replaced", "drain"}`: drains the server (`true`: it
//!   is chosen for no new request) or takes the drain away;
//! - `POST /api/upstreams/<name>/weight` with `{"index", "address", "replaced", "weight"}`: sets the weight that the
//!   choice goes by in place of the weight of the configuration (1 to 100), or takes it away (`null`; a body without
//!   `weight` is 400, and is not taken for `null`);
//! - `POST /api/upstreams/<name>/clear` with `{"index", "address", "replaced"}`: clears the failures that count against
//!   the server: one that was left out for them is chosen again at once, and one that the checks found unhealthy is
//!   not, for only its checks (`passes` in a row passing) make it healthy again.
//!
//! The server is named by the group (404 for a name that does not have the form of the name of a group, without asking
//! the proxy), `index` (its place in the group, a whole number from 0 to 63) and `address` (an IP address and a port),
//! as the servers of an answer of the state show them, and `replaced` is the `replaced` of that answer. The proxy does
//! the order only if it has not read the configuration file again since (the same `replaced`) and its group has a
//! server at that place with that address; else it does nothing. What is done is kept by the proxy as long as it runs,
//! through the readings of the configuration, and is gone when it stops. A body that is not read, or has an `index`, an
//! `address`, a `weight` or a `replaced` that is not what is said, is 400, and the proxy is not asked.
//!
//! The steps of an order, as for a switch of the rules: the audit log is written first with the user, the target
//! (`<group>/<index> <address>`) and the value that was asked for (`after`: `on` or `off`, the weight or `none`; nothing
//! for `clear`), and not the value that the server had, for the client's word about it is no fact to keep; a line that
//! cannot be written makes the answer 503 and the order none. Then the proxy is ordered once (once more after 250 ms if
//! it had no place for the order, which it did not read; an order that may have been taken is never sent again), and a
//! line is written again as `failed`, with its reason, for what is not done. The answers: 200 `{"result": "done",
//! "replaced"}`; 404 for a group that the proxy does not have (the reason `unknown group`); 409 with `configuration
//! changed` or `server changed` (the server is not as the client saw it; the same words are the reasons of the line of
//! the audit log) and with `the proxy does not know this operation` for a proxy of an older version (the reason
//! `version`); 503 with `the proxy is busy` (it had no place for the order twice; `busy`) or `the result is not known`
//! (it could not be reached, did not answer in time, said `busy`, or sent no answer; `unconfirmed`: the order may have
//! been done). An order is a value, not a step, so what the client should do after a 503 is read the state and send
//! it again.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};

use super::audit::{AuditLog, Outcome};
use super::server::{Answer, Gate, Handler, Req, Route, json_body};
use super::users::Role;
use super::users::auth::{Cx, Who};
use super::waf::control::{Asked, Control, Ordered, Refusal, Target};
use crate::config::{AdminConfig, MAX_SERVERS, MainFile, name_ok};

/// The path of one group in a request; in the table it is `/api/upstreams/*`.
const GROUP: &str = "/api/upstreams/";
/// The most pages that may be asked for: 0 up to this number, not including it.
const PAGES: u8 = 64;
const BAD_PAGE: &str = "the page is not a whole number from 0 to 63";
const BAD_INDEX: &str = "the index is not a whole number from 0 to 63";
const BAD_ADDRESS: &str = "the address is not an IP address and a port";
const BAD_WEIGHT: &str = "the weight is not null or a whole number from 1 to 100";
/// The sentence for a proxy that does not know the orders on a server: a version that is not this one.
const OLD_PROXY: &str = "the proxy does not know this operation";

/// What a route of the state of the groups does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Groups,
    Group,
    Drain,
    Weight,
    Clear,
}

impl Op {
    /// The action that the audit log calls the operation.
    pub const fn action(self) -> &'static str {
        match self {
            Op::Groups => "upstreams",
            Op::Group => "upstream",
            Op::Drain => "upstream_drain",
            Op::Weight => "upstream_weight",
            Op::Clear => "upstream_clear",
        }
    }
}

const fn route(method: Method, path: &'static str, least: Role, op: Op) -> Route {
    Route {
        method,
        path,
        handler: Handler::Upstreams(op),
        least: Some(least),
        gate: Gate::Open,
        token: true,
        action: op.action(),
    }
}

/// The routes of the state of the groups and of the orders on a server. A `*` in a path stands for the name of a group.
pub(super) static ROUTES: [Route; 5] = [
    route(Method::GET, "/api/upstreams", Role::Viewer, Op::Groups),
    route(Method::GET, "/api/upstreams/*", Role::Viewer, Op::Group),
    route(
        Method::POST,
        "/api/upstreams/*/drain",
        Role::Operator,
        Op::Drain,
    ),
    route(
        Method::POST,
        "/api/upstreams/*/weight",
        Role::Operator,
        Op::Weight,
    ),
    route(
        Method::POST,
        "/api/upstreams/*/clear",
        Role::Operator,
        Op::Clear,
    ),
];

/// The path as the table has it: a path below `/api/upstreams/` is `/api/upstreams/*`, or, with `drain`, `weight` or
/// `clear` after the name, `/api/upstreams/*/drain` and so on. Any other path below it is not in the table.
pub(super) fn pattern(path: &str) -> &str {
    match path.strip_prefix(GROUP).map(|rest| rest.split_once('/')) {
        Some(None) => "/api/upstreams/*",
        Some(Some((_, "drain"))) => "/api/upstreams/*/drain",
        Some(Some((_, "weight"))) => "/api/upstreams/*/weight",
        Some(Some((_, "clear"))) => "/api/upstreams/*/clear",
        _ => path,
    }
}

/// The routes of the state of the groups and of the orders on a server.
pub struct Upstreams {
    control: Control,
    audit: Arc<AuditLog>,
}

/// The server and the value that an order of a request is for.
struct Order {
    target: Target,
    change: Change,
}

/// What an order does, with the value that it asks for.
#[derive(Clone, Copy)]
enum Change {
    Drain(bool),
    Weight(Option<u8>),
    Clear,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DrainBody {
    index: u64,
    address: String,
    replaced: u64,
    drain: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WeightBody {
    index: u64,
    address: String,
    replaced: u64,
    /// A whole number, or `null` to take away the weight that was set. The key is there in every request: a request
    /// that leaves it out is not read as one that takes the weight away.
    #[serde(deserialize_with = "Option::deserialize")]
    weight: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClearBody {
    index: u64,
    address: String,
    replaced: u64,
}

/// The server that a body names, as an answer of the state shows it.
fn target_of(index: u64, address: &str, replaced: u64) -> Result<Target, Answer> {
    let bad = |words| Answer::error(StatusCode::BAD_REQUEST, words);
    let index = u8::try_from(index)
        .ok()
        .filter(|index| usize::from(*index) < MAX_SERVERS)
        .ok_or_else(|| bad(BAD_INDEX))?;
    let address: SocketAddr = address.parse().map_err(|_| bad(BAD_ADDRESS))?;
    Ok(Target {
        index,
        address,
        replaced,
    })
}

/// The server and the order that the body of a request to drain a server has.
fn drain_of(req: &Req) -> Result<Order, Answer> {
    let body: DrainBody = json_body(req)?;
    Ok(Order {
        target: target_of(body.index, &body.address, body.replaced)?,
        change: Change::Drain(body.drain),
    })
}

/// The server and the order that the body of a request to set the weight of a server has.
fn weight_of(req: &Req) -> Result<Order, Answer> {
    let body: WeightBody = json_body(req)?;
    let target = target_of(body.index, &body.address, body.replaced)?;
    let weight = body
        .weight
        .map(|number| {
            u8::try_from(number)
                .ok()
                .filter(|weight| (1..=100).contains(weight))
                .ok_or_else(|| Answer::error(StatusCode::BAD_REQUEST, BAD_WEIGHT))
        })
        .transpose()?;
    Ok(Order {
        target,
        change: Change::Weight(weight),
    })
}

/// The server and the order that the body of a request to clear the failures of a server has.
fn clear_of(req: &Req) -> Result<Order, Answer> {
    let body: ClearBody = json_body(req)?;
    Ok(Order {
        target: target_of(body.index, &body.address, body.replaced)?,
        change: Change::Clear,
    })
}

/// The page that the query (the part after the `?`) asks for: 0 for none, else `page=<n>` alone, `n` a whole number
/// from 0 to 63 in digits. Anything else is refused.
fn page_of(query: &str) -> Result<u8, Answer> {
    let bad = || Answer::error(StatusCode::BAD_REQUEST, BAD_PAGE);
    if query.is_empty() {
        return Ok(0);
    }
    let digits = query.strip_prefix("page=").ok_or_else(bad)?;
    if digits.is_empty() || digits.len() > 2 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    digits
        .parse::<u8>()
        .ok()
        .filter(|page| *page < PAGES)
        .ok_or_else(bad)
}

/// The answer of the route: whether the proxy was reached, whether it is of an older version, and what it said.
fn seen(reachable: bool, older: bool, proxy: Option<Value>) -> Answer {
    Answer::json(
        StatusCode::OK,
        json!({"reachable": reachable, "older": older, "proxy": proxy}),
    )
}

impl Upstreams {
    /// The routes over the control socket at `control`, of a proxy whose kernel may take `ready` to be ready, with the
    /// `audit` log that the orders on a server are written to.
    pub fn new(control: &Path, ready: Duration, audit: Arc<AuditLog>) -> Upstreams {
        Upstreams {
            control: Control::new(control, ready),
            audit,
        }
    }

    /// The routes of the configuration `loaded`, whose `admin` object is `admin`.
    pub fn from_config(loaded: &MainFile, admin: &AdminConfig, audit: Arc<AuditLog>) -> Upstreams {
        Upstreams::new(&admin.control, loaded.proxy.ready_wait, audit)
    }

    /// Answers a request of the route `op`, from the user `who`. It waits for the proxy.
    pub fn handle(&self, op: Op, req: &Req, who: &Who, cx: &Cx<'_>) -> Answer {
        match op {
            Op::Groups => match page_of(&req.query) {
                Ok(page) => self.groups(page),
                Err(answer) => answer,
            },
            Op::Group => {
                let Some(name) = req.path.strip_prefix(GROUP).filter(|name| name_ok(name)) else {
                    return Answer::error(StatusCode::NOT_FOUND, "not found");
                };
                match page_of(&req.query) {
                    Ok(page) => self.group(name, page),
                    Err(answer) => answer,
                }
            }
            Op::Drain => self.operate(op, req, who, cx, drain_of),
            Op::Weight => self.operate(op, req, who, cx, weight_of),
            Op::Clear => self.operate(op, req, who, cx, clear_of),
        }
    }

    /// A request to act on one server of the group in its path: the steps of the module documentation. `order_of` reads
    /// the body of the route.
    fn operate(
        &self,
        op: Op,
        req: &Req,
        who: &Who,
        cx: &Cx<'_>,
        order_of: fn(&Req) -> Result<Order, Answer>,
    ) -> Answer {
        let Some(name) = req
            .path
            .strip_prefix(GROUP)
            .and_then(|rest| rest.split_once('/'))
            .map(|(name, _)| name)
            .filter(|name| name_ok(name))
        else {
            return Answer::error(StatusCode::NOT_FOUND, "not found");
        };
        let Order { target, change } = match order_of(req) {
            Ok(order) => order,
            Err(answer) => return answer,
        };
        let place = format!("{name}/{} {}", target.index, target.address);
        let value = match change {
            Change::Drain(on) => Some(if on { "on" } else { "off" }.to_owned()),
            Change::Weight(Some(weight)) => Some(weight.to_string()),
            Change::Weight(None) => Some("none".to_owned()),
            Change::Clear => None,
        };
        let event = who.event(cx, op.action(), Outcome::Ok).target(&place);
        let event = match &value {
            Some(value) => event.after(value),
            None => event,
        };
        if self.audit.write(&event).is_err() {
            return Answer::unavailable();
        }
        let ordered = match change {
            Change::Drain(on) => self.control.drain(name, target, on),
            Change::Weight(weight) => self.control.weight(name, target, weight),
            Change::Clear => self.control.clear(name, target),
        };
        // What is not done is written again, as a failure of an order that was audited before it was sent.
        let failed = |reason: &'static str| {
            let event = who
                .event(cx, op.action(), Outcome::Failed)
                .target(&place)
                .reason(reason);
            let _ = self.audit.write(&event);
        };
        match ordered {
            Ordered::Done { replaced } => Answer::json(
                StatusCode::OK,
                json!({"result": "done", "replaced": replaced}),
            ),
            Ordered::Refused(Refusal::Group) => {
                failed(Refusal::Group.words());
                Answer::error(StatusCode::NOT_FOUND, "not found")
            }
            Ordered::Refused(why) => {
                failed(why.words());
                Answer::error(StatusCode::CONFLICT, why.words())
            }
            Ordered::Older => {
                failed("version");
                Answer::error(StatusCode::CONFLICT, OLD_PROXY)
            }
            Ordered::NoPlace => {
                failed("busy");
                Answer::error(StatusCode::SERVICE_UNAVAILABLE, "the proxy is busy")
            }
            Ordered::Unknown => {
                failed("unconfirmed");
                Answer::error(StatusCode::SERVICE_UNAVAILABLE, "the result is not known")
            }
        }
    }

    fn groups(&self, page: u8) -> Answer {
        match self.control.upstreams(page) {
            Asked::Answer(answer) => seen(true, false, Some(answer.json())),
            Asked::Busy => seen(true, false, None),
            Asked::Older => seen(true, true, None),
            // The proxy cannot say that it has no group for a question that names none.
            Asked::Unreachable | Asked::Unknown => seen(false, false, None),
        }
    }

    fn group(&self, name: &str, page: u8) -> Answer {
        match self.control.servers(name, page) {
            Asked::Answer(answer) => seen(true, false, Some(answer.json())),
            Asked::Busy => seen(true, false, None),
            Asked::Older => seen(true, true, None),
            Asked::Unknown => Answer::error(StatusCode::NOT_FOUND, "not found"),
            Asked::Unreachable => seen(false, false, None),
        }
    }
}

#[cfg(test)]
mod tests;
