//! The issue of the certificates of the sites with `acme` of a version of the store before the version is in force:
//! `POST /api/managed/issue` asks for it, and `GET /api/managed/issue` tells whether the configuration names the socket
//! of the unit that does it and what the last run was. The admin process issues nothing itself: it asks the unit at
//! `admin.acme_socket`, which runs `acme serve` (see `acme::command` and `run::remote`), and the command there reaches
//! the CA, holds the account key and writes the certificates. The proxy answers the challenge of the CA for the hosts of
//! the version while the command waits (see `inbound::challenge`), which only works when the DNS names of those hosts
//! already point at this proxy on port 80.
//!
//! `POST` has the body `{"version"}`, 64 lowercase hexadecimal digits, a version of the store; and these steps, of which
//! the first that refuses answers:
//! 1. The body: one that is not the JSON of the route is 400, and so is a version that is not 64 lowercase digits.
//! 2. A main file that had no `managed` when the process started is 409, and so is a configuration that names no
//!    `acme_socket`. Not audited.
//! 3. The store: one that cannot be opened is 500, a version that it does not have is 404.
//! 4. The right to run (see `remote`): one run of the unit at a time in this process; another one under way is 409, and a
//!    process that stops is 503. Not audited. There is no hold here: what the CA counts is the failed validations of a
//!    host, which the command records for each host (see `acme::guard`) and answers for with the time from which a new try
//!    is allowed. A unit that is not there, a refused configuration and a run that is under way are tried again at once.
//! 5. The audit log takes the line `managed-issue`, with the name of the version, before the unit is asked: one that it
//!    does not take is 503, and nothing is asked. The line has no certificate, key, host or word of the CA.
//! 6. The run starts on a thread of its own: 202 with `version` and `run` (see `remote`). A run that does not end with
//!    `done` has a second line, `failed`, with the word `failed` or `refused` (the command ended with 1 or 2), one of
//!    `missing`, `denied`, `busy`, `timeout`, `cut` (no answer, see `run::remote`), or `panic`.
//!
//! `GET` is 200 `{"configured", "run"}`, for an operator and with a token: `run` is `null` before the first run.
//! What the run did is read from the certificates of the version (`GET /api/managed/certificates/<name>`) once it has
//! ended; its `lines` are what the command wrote, which are its result lines (`site <name> renewed`, `valid` or `failed`)
//! and fixed sentences.

use http::StatusCode;
use serde::Deserialize;
use serde_json::json;

use super::job::{Caller, version_of};
use super::routes::{Managed, conflict, failed, not_found, unmanaged};
use crate::admin::audit::Outcome;
use crate::admin::remote::Task;
use crate::admin::server::{Answer, Req, json_body};
use crate::admin::users::auth::{Cx, Who};
use crate::rules::bundle::hex;
use crate::run::remote::Request;

/// The action of the audit log.
const ISSUE: &str = "managed-issue";

/// The body of the request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    version: String,
}

impl Managed {
    pub(super) fn issue(&self, req: &Req, who: &Who, cx: &Cx<'_>) -> Answer {
        let body: Body = match json_body(req) {
            Ok(body) => body,
            Err(answer) => return answer,
        };
        let version = match version_of(&body.version) {
            Ok(version) => version,
            Err(answer) => return answer,
        };
        if self.dir.is_none() {
            return unmanaged();
        }
        if !self.issue.configured() {
            return conflict("the configuration names no acme_socket");
        }
        let store = match self.store() {
            Ok(store) => store,
            Err(answer) => return answer,
        };
        match store.versions() {
            Ok(list) if list.iter().any(|listed| listed.name == version) => {}
            Ok(_) => return not_found(),
            Err(e) => return failed(e),
        }
        let (name, caller) = (hex(&version), Caller::of(who, cx));
        let seat = match self.issue.seat() {
            Ok(seat) => seat,
            Err(answer) => return answer,
        };
        if self
            .audit
            .write(&caller.event(ISSUE, Outcome::Ok).target(&name))
            .is_err()
        {
            return Answer::unavailable();
        }
        let (audit, noted, target) = (self.audit.clone(), caller.clone(), name.clone());
        let task = Task {
            kind: "issue",
            actor: caller.name().to_owned(),
            target: Some(name.clone()),
            request: Request::Issue(version),
            body: Vec::new(),
            failed: Box::new(move |reason| {
                let event = noted.event(ISSUE, Outcome::Failed);
                let _ = audit.write(&event.target(&target).reason(reason));
            }),
        };
        match self.issue.go(seat, task) {
            Ok(run) => Answer::json(StatusCode::ACCEPTED, json!({"version": name, "run": run})),
            Err(answer) => {
                let event = caller.event(ISSUE, Outcome::Failed);
                let _ = self.audit.write(&event.target(&name).reason("thread"));
                answer
            }
        }
    }

    pub(super) fn issue_state(&self) -> Answer {
        if self.dir.is_none() {
            return unmanaged();
        }
        Answer::json(
            StatusCode::OK,
            json!({"configured": self.issue.configured(), "run": self.issue.last()}),
        )
    }
}

#[cfg(test)]
mod tests;
