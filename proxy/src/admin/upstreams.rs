//! The routes of the state of the upstream groups and of their servers, which the proxy tells by its control socket
//! (see `waf::control`, which has the questions and reads the answers; `run::control` is the socket). They only read:
//! nothing is written to the audit log when they answer, but a request that `server` refuses before they run is written
//! to it, as for every route with a credential. They work with or without `managed`, for the groups are those of the
//! configuration that the proxy has in force, whichever file it has them from.
//!
//! The routes (a viewer may use both, and so may a request with an API token, as the records and the generations,
//! which show the addresses of the servers as well):
//! - `GET /api/upstreams?page=<n>`: the groups of the configuration in force, 16 to a page (see below);
//! - `GET /api/upstreams/<name>?page=<n>`: the servers of that group, 8 to a page. 404 for a name that does not have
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

use std::path::Path;
use std::time::Duration;

use http::{Method, StatusCode};
use serde_json::{Value, json};

use super::server::{Answer, Gate, Handler, Req, Route};
use super::users::Role;
use super::waf::control::{Asked, Control};
use crate::config::{AdminConfig, MainFile, name_ok};

/// The path of one group in a request; in the table it is `/api/upstreams/*`.
const GROUP: &str = "/api/upstreams/";
/// The most pages that may be asked for: 0 up to this number, not including it.
const PAGES: u8 = 64;
const BAD_PAGE: &str = "the page is not a whole number from 0 to 63";

/// What a route of the state of the groups does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Groups,
    Group,
}

impl Op {
    /// The action that the audit log calls the operation.
    pub const fn action(self) -> &'static str {
        match self {
            Op::Groups => "upstreams",
            Op::Group => "upstream",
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

/// The routes of the state of the groups. A `*` at the end of a path stands for the name of a group.
pub(super) static ROUTES: [Route; 2] = [
    route(Method::GET, "/api/upstreams", Role::Viewer, Op::Groups),
    route(Method::GET, "/api/upstreams/*", Role::Viewer, Op::Group),
];

/// The routes of the state of the groups.
pub struct Upstreams {
    control: Control,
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
    /// The routes over the control socket at `control`, of a proxy whose kernel may take `ready` to be ready.
    pub fn new(control: &Path, ready: Duration) -> Upstreams {
        Upstreams {
            control: Control::new(control, ready),
        }
    }

    /// The routes of the configuration `loaded`, whose `admin` object is `admin`.
    pub fn from_config(loaded: &MainFile, admin: &AdminConfig) -> Upstreams {
        Upstreams::new(&admin.control, loaded.proxy.ready_wait)
    }

    /// Answers a request of the route `op`. It waits for the proxy.
    pub fn handle(&self, op: Op, req: &Req) -> Answer {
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
