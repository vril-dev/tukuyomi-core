//! The routes that fetch a reputation list and put one in through the unit that does it, `POST /api/reputation/fetch`,
//! `POST /api/reputation/import` and `GET /api/reputation/run`, for an operator and with a token. They need the
//! `reputation_store` of the configuration and `admin.reputation_socket`, the socket of the unit that runs `reputation
//! serve` (see `gateway::policy::reputation::command` and `run::remote`); without the socket every one of them is 409
//! and the state says so. The admin process fetches nothing itself and has no URL, no address of the provider and no
//! right to write the store: the command in the unit has them. The state of the store, the list that it has chosen and
//! the list that the proxy uses, is `GET /api/reputation` (see `waf::reputation`), which these routes do not change.
//!
//! - `POST /api/reputation/fetch` has no body (one that has any is 400). The unit fetches the list from the one address
//!   that the configuration names, checks it as the command does, and chooses it, unless the list in use was put in less
//!   than 10 minutes before or it is far from the list in use (see the command). 409 for a configuration without
//!   `reputation_store` or without its `feed`.
//! - `POST /api/reputation/import` has the body `{"list", "force"?}`: `list` is the list as text, of 1 byte to 8 MiB (the
//!   body of the request may be 12 MiB: a list is escaped in JSON), and `force`, `false` when it is left out, asks that
//!   the list be put in even when it is far from the list in use (more than half and less than twice of it for the
//!   ranges and for the addresses of each family are near). The unit checks the list again, and the store as the command
//!   does. A list over 8 MiB is 413 and an empty one 400, and the unit is not asked.
//! - `GET /api/reputation/run` is 200 `{"fetch", "import", "run"}`: whether a fetch and an import can be asked for (the
//!   configuration has what they need), and the last run, as `remote` tells it, `null` before the first.
//!
//! The steps of the two that ask, and the first that refuses answers: the body (400), the configuration (409), for a
//! fetch the hold (a fetch is not asked for again within a minute of the last one's start, whatever its end: 429, which
//! is not written to the audit log, and which is the only limit of the admin process on a fetch that failed), the right to run (409 for one that is under way, 503 for a process that stops), and
//! the audit log, which takes the line `reputation-fetch` or `reputation-import` before the unit is asked, with no
//! target for a fetch and the SHA-256 of the list for an import (one that it does not take is 503). Then the run starts
//! on a thread of its own: 202 with `run`. A run that does not end with `done` has a second line, `failed`, with the word
//! `failed` or `refused` (the command ended with 1 or 2), one of `missing`, `denied`, `busy`, `timeout`, `cut` (no answer),
//! or `panic`. No line has the list, a URL, an address of the provider or a word that it sent: the `lines` of a run are
//! what the command says, which are fixed sentences, the SHA-256 of the list and its counts.

use std::sync::Arc;
use std::time::Duration;

use http::{Method, StatusCode};
use serde::Deserialize;
use serde_json::json;

use super::audit::{AuditLog, Outcome};
use super::managed::Caller;
use super::remote::{Remote, Task};
use super::server::{Answer, Gate, Handler, Req, Route, json_body};
use super::users::Role;
use super::users::auth::{Cx, Who};
use crate::config::{AdminConfig, MainFile};
use crate::log::Log;
use crate::policy::reputation::MAX_BYTES;
use crate::rules::bundle::{hex, sha256};
use crate::run::remote::Request;

const FETCH: &str = "/api/reputation/fetch";
const IMPORT: &str = "/api/reputation/import";
const RUN: &str = "/api/reputation/run";
/// The most bytes of the body of an import: a list of 8 MiB, with what JSON escapes in it.
const IMPORT_BODY_MAX: usize = 12 << 20;
/// What the unit may take: the command fetches for 30 seconds at most, and a list is checked and written.
const RUN_WAIT: Duration = Duration::from_secs(90);
/// How soon after the start of a fetch another one is asked for.
const FETCH_HOLD: Duration = Duration::from_secs(60);
const HELD: &str = "fetch";

/// What a route of the reputation list does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Fetch,
    Import,
    Run,
}

impl Op {
    /// The action that the audit log calls the operation.
    pub const fn action(self) -> &'static str {
        match self {
            Op::Fetch => "reputation-fetch",
            Op::Import => "reputation-import",
            Op::Run => "reputation-run",
        }
    }
}

const fn route(method: Method, path: &'static str, op: Op) -> Route {
    Route {
        method,
        path,
        handler: Handler::Reputation(op),
        least: Some(Role::Operator),
        gate: Gate::Open,
        token: true,
        action: op.action(),
    }
}

/// The routes of the fetch and the import of a reputation list.
pub(super) static ROUTES: [Route; 3] = [
    route(Method::POST, FETCH, Op::Fetch),
    route(Method::POST, IMPORT, Op::Import),
    route(Method::GET, RUN, Op::Run),
];

/// The most bytes of a body, for the one request whose body may be longer than the usual limit.
pub(super) fn body_limit(method: &Method, path: &str) -> Option<usize> {
    (*method == Method::POST && path == IMPORT).then_some(IMPORT_BODY_MAX)
}

/// The body of an import.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportBody {
    list: String,
    #[serde(default)]
    force: bool,
}

/// The routes of the reputation list.
pub struct Reputation {
    remote: Remote,
    /// Whether the configuration has `reputation_store`, and then whether that has a `feed`.
    store: Option<bool>,
    audit: Arc<AuditLog>,
}

impl Reputation {
    /// The routes of the configuration `loaded`, whose `admin` object is `admin`.
    pub fn from_config(
        loaded: &MainFile,
        admin: &AdminConfig,
        audit: Arc<AuditLog>,
        log: Log,
    ) -> Reputation {
        Reputation {
            remote: Remote::new(admin.reputation_socket.as_deref(), RUN_WAIT, log),
            store: loaded
                .reputation_store
                .as_ref()
                .map(|store| store.feed.is_some()),
            audit,
        }
    }

    /// Tells that the process is stopping, so that no run starts.
    pub fn interrupt(&self) {
        self.remote.interrupt();
    }

    /// Answers a request of the route `op`, from the user `who`.
    pub fn handle(&self, op: Op, req: &Req, who: &Who, cx: &Cx<'_>) -> Answer {
        match op {
            Op::Run => self.state(),
            Op::Fetch => self.fetch(req, who, cx),
            Op::Import => self.import(req, who, cx),
        }
    }

    fn state(&self) -> Answer {
        let socket = self.remote.configured();
        Answer::json(
            StatusCode::OK,
            json!({
                "fetch": socket && self.store == Some(true),
                "import": socket && self.store.is_some(),
                "run": self.remote.last(),
            }),
        )
    }

    /// Why nothing can be asked for: the configuration has no `reputation_store` (or, for a fetch, no `feed`), or no
    /// socket. The answer is 409.
    fn unready(&self, feed: bool) -> Option<Answer> {
        let conflict = |words| Some(Answer::error(StatusCode::CONFLICT, words));
        match self.store {
            None => conflict("the configuration has no reputation_store object"),
            Some(false) if feed => {
                conflict("the configuration has no reputation_store feed object")
            }
            Some(_) if !self.remote.configured() => {
                conflict("the configuration names no reputation_socket")
            }
            Some(_) => None,
        }
    }

    fn fetch(&self, req: &Req, who: &Who, cx: &Cx<'_>) -> Answer {
        if !req.body.is_empty() {
            return Answer::error(StatusCode::BAD_REQUEST, "bad request");
        }
        if let Some(answer) = self.unready(true) {
            return answer;
        }
        let caller = Caller::of(who, cx);
        // A fetch that is held back is not written to the audit log: nothing was asked, and a request that is repeated
        // could fill the log.
        if self.remote.held(HELD).is_some() {
            return Answer::error(
                StatusCode::TOO_MANY_REQUESTS,
                "the list was fetched less than a minute ago: try again later",
            );
        }
        self.ask(Op::Fetch, caller, None, Request::Fetch, Vec::new())
    }

    fn import(&self, req: &Req, who: &Who, cx: &Cx<'_>) -> Answer {
        let body: ImportBody = match json_body(req) {
            Ok(body) => body,
            Err(answer) => return answer,
        };
        if body.list.is_empty() {
            return Answer::error(StatusCode::BAD_REQUEST, "the list is empty");
        }
        if body.list.len() > MAX_BYTES {
            return Answer::error(StatusCode::PAYLOAD_TOO_LARGE, "the list is over 8 MiB");
        }
        if let Some(answer) = self.unready(false) {
            return answer;
        }
        let list = body.list.into_bytes();
        let target = hex(&sha256(&list));
        let request = Request::Import {
            length: list.len(),
            force: body.force,
        };
        self.ask(Op::Import, Caller::of(who, cx), Some(target), request, list)
    }

    /// Steps of the module documentation from the right to run on: the line of the audit log, then the run.
    fn ask(
        &self,
        op: Op,
        caller: Caller,
        target: Option<String>,
        request: Request,
        body: Vec<u8>,
    ) -> Answer {
        let seat = match self.remote.seat() {
            Ok(seat) => seat,
            Err(answer) => return answer,
        };
        let action = op.action();
        let before = caller.event(action, Outcome::Ok);
        let before = match &target {
            Some(target) => before.target(target),
            None => before,
        };
        if self.audit.write(&before).is_err() {
            return Answer::unavailable();
        }
        if op == Op::Fetch {
            self.remote.hold(HELD, FETCH_HOLD);
        }
        let (audit, noted, named) = (self.audit.clone(), caller.clone(), target.clone());
        let task = Task {
            kind: if op == Op::Fetch { "fetch" } else { "import" },
            actor: caller.name().to_owned(),
            target,
            request,
            body,
            failed: Box::new(move |reason| {
                let event = noted.event(action, Outcome::Failed);
                let event = match &named {
                    Some(target) => event.target(target),
                    None => event,
                };
                let _ = audit.write(&event.reason(reason));
            }),
        };
        match self.remote.go(seat, task) {
            Ok(run) => Answer::json(StatusCode::ACCEPTED, json!({"run": run})),
            Err(answer) => {
                let _ = self
                    .audit
                    .write(&caller.event(action, Outcome::Failed).reason("thread"));
                answer
            }
        }
    }
}

#[cfg(test)]
mod tests;
