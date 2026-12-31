//! The route that searches the records in the database: `GET /api/records/search`. It asks the search process of the
//! records shipper (`tukuyomi-records-ship search`) over the socket `records.search.socket` (see `client`, and
//! `log::search` for what is asked and answered); this process never holds the connection string of the database, a
//! statement or a message of the database. The route is there only when the configuration has `records.search`; else
//! it is 404 with `records search is not configured`.
//!
//! An operator may use it, and so may a request with an API token, as the audit log: the records of a long time show
//! the addresses of the clients and the paths they asked for, which the files of the records, kept for hours, do not.
//! The query has these fields, each at most once: `from` and `to` (a time in UTC in RFC 3339 form with `Z` and a
//! fraction of up to 9 digits or none; `to` is the time now when it is left out), `type`, `class`, `status`, `rule`,
//! `id`, `client`, `generation`, `engine` and `ruled` (as `GET /api/records` takes them, and with the same meaning),
//! and, together or not at all, `after_ts` and `after_id`, which are the `ts` and `id` of the `next` of an earlier
//! answer. A value is percent-decoded; a field that is not known, a value that is not of the form of its field, a
//! field twice and a range that is missing, backwards or over 31 days are 400, each with a fixed sentence. The range is
//! needed, but for a search by `id` alone.
//!
//! The answer is `{"records": [...], "next": {"ts", "id"} | null, "latest": <time> | null}`: at most 500 records, the
//! newest first, each the JSON object that the proxy wrote (the lines that are not an object with a `ts` are left
//! out, as in `GET /api/records`); `next` is where to go on (the `after_ts` and `after_id` of the next request) and is
//! `null` when the whole range was searched, and it is set also when the answer has no record: a search stops after a
//! few seconds and says how far it got, and the time of `next` is that place; `latest` is the time of the newest
//! record in the database, so that the screen can say how far behind the shipper is.
//!
//! One search runs at a time in this process; another one at the same time is 503 and does not wait. The failures
//! of the search are 503, each with a fixed sentence: the search process cannot be reached, it cannot connect to the
//! database, the database refused its login, a statement of the database took too long (the range is to be made
//! shorter), the tables are newer than this program or not there, the database refused or failed the search, and the
//! answer of the search process is not one. Nothing that the database or the search process said is passed on.
//!
//! Every search that was carried out or failed (but not a request that was refused before, for its query or for
//! another search under way) is written to the audit log with the action `records_search`: `ok` or `failed` (with
//! the `reason`: the word of the failure, `unreachable` or `answer`), and the names of the fields that the request
//! used as the `target` (`from,to,client`; `after` for the position of a request that goes on), never their values.
//! The line is written when the search has ended and before the answer is given: when it cannot be written, the
//! answer is 503 and the records are not given.

mod client;

use std::sync::{Mutex, MutexGuard, TryLockError};

use http::{Method, StatusCode};
use serde_json::{Value, json};

use self::client::{Client, Searched};
use super::audit::{AuditLog, Outcome};
use super::server::{Answer, Gate, Handler, Req, Route};
use super::users::Role;
use super::users::auth::{Cx, Who};
use crate::config::MainFile;
use crate::log::search::{Failure, Page, Request, Wire};
use std::sync::Arc;

/// The most bytes of a value of the query, once decoded.
const VALUE_MAX: usize = 128;
/// The action of the audit log.
const ACTION: &str = "records_search";

pub const NOT_CONFIGURED: &str = "records search is not configured";
pub const BUSY: &str = "a search is under way";
pub const UNREACHABLE: &str = "the search process cannot be reached";
pub const INVALID: &str = "the answer of the search process is not valid";
const CONNECT: &str = "the search process cannot connect to the database";
const LOGIN: &str = "the database refused the login of the search process";
const TIMEOUT: &str = "the database did not answer in time";
const NEWER: &str = "the schema of the database is newer than this program";
const MISSING: &str =
    "the tables of the records are not in the database, or the user of the search cannot see them";
const FAILED: &str = "the database refused or failed the search";

/// What a route of the search does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Search,
}

/// The routes of the search. A path that is not in the table is 404.
pub(super) static ROUTES: [Route; 1] = [Route {
    method: Method::GET,
    path: "/api/records/search",
    handler: Handler::Search(Op::Search),
    least: Some(Role::Operator),
    gate: Gate::Open,
    token: true,
    action: ACTION,
}];

/// The search of the records in the database.
pub struct Search {
    client: Client,
    audit: Arc<AuditLog>,
    /// The one search that runs; a request that finds it taken does not wait.
    reading: Mutex<()>,
}

/// The text that `value` percent-decodes to. None: a `%` without two digits after it, text that is not UTF-8, a
/// control character, or more than `VALUE_MAX` bytes.
fn unescape(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let digits = value.get(at + 1..at + 3)?;
            out.push(u8::from_str_radix(digits, 16).ok()?);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    let text = String::from_utf8(out).ok()?;
    (text.len() <= VALUE_MAX && !text.chars().any(char::is_control)).then_some(text)
}

/// The search that the query (the part after the `?`) asks for, or the sentence that says why it is refused.
pub fn parse(query: &str) -> Result<Request, &'static str> {
    let mut wire = Wire {
        op: "search".to_owned(),
        ..Wire::default()
    };
    let mut seen: Vec<&str> = Vec::new();
    for pair in query.split('&').filter(|_| !query.is_empty()) {
        let (key, value) = pair
            .split_once('=')
            .ok_or("a field of the query has no value")?;
        if seen.contains(&key) {
            return Err("a field of the query is given twice");
        }
        seen.push(key);
        let value = unescape(value).ok_or("a value of the query is not valid")?;
        match key {
            "from" => wire.from = Some(value),
            "to" => wire.to = Some(value),
            "type" => wire.kind = Some(value),
            "class" => wire.class = Some(value),
            "status" => wire.status = Some(value),
            "rule" => wire.rule = Some(value),
            "id" => wire.id = Some(value),
            "client" => wire.client = Some(value),
            "generation" => wire.generation = Some(value),
            "engine" => wire.engine = Some(value),
            // `true` and nothing else: the field only asks for these records, and no value asks for the others.
            "ruled" if value == "true" => wire.ruled = true,
            "ruled" => return Err("a value of the query is not of the form of its field"),
            "after_ts" => wire.after_ts = Some(value),
            "after_id" => wire.after_id = Some(value),
            _ => return Err("a field of the query is not known"),
        }
    }
    // The end of the range is the time now when it is left out.
    if wire.from.is_some() && wire.to.is_none() {
        wire.to = Some(crate::log::search::Micros::now().text());
    }
    Request::from_wire(&wire)
}

/// The sentence for a failure that the search process told.
fn failure_words(failure: Failure) -> &'static str {
    match failure {
        // The search process checks the request again by the rules that this process checked it by: a request that it
        // refuses is one that this process did not, and is told as an answer that is not right.
        Failure::BadRequest => INVALID,
        Failure::Connect => CONNECT,
        Failure::Login => LOGIN,
        Failure::Timeout => TIMEOUT,
        Failure::Newer => NEWER,
        Failure::Missing => MISSING,
        Failure::Failed => FAILED,
    }
}

/// The answer for a page: the records that are objects with a `ts`.
fn page_answer(page: Page) -> Answer {
    let records: Vec<Value> = page
        .lines
        .iter()
        .filter_map(|line| match serde_json::from_str::<Value>(line) {
            Ok(record @ Value::Object(_)) if record.get("ts").is_some_and(Value::is_string) => {
                Some(record)
            }
            _ => None,
        })
        .collect();
    Answer::json(
        StatusCode::OK,
        json!({
            "records": records,
            "next": page.next.map(|next| json!({"ts": next.ts.text(), "id": next.id.to_string()})),
            "latest": page.latest.map(|latest| latest.text()),
        }),
    )
}

impl Search {
    /// The route over the socket of `records.search` of the configuration, with the `audit` log; none when the
    /// configuration has none.
    pub fn from_config(loaded: &MainFile, audit: Arc<AuditLog>) -> Option<Search> {
        let search = loaded.records.as_ref()?.search.as_ref()?;
        Some(Search {
            client: Client::new(&search.socket),
            audit,
            reading: Mutex::new(()),
        })
    }

    /// The right to run a search in this process, which one request has at a time; a request that finds it taken is
    /// told so, and does not wait.
    fn running(&self) -> Result<MutexGuard<'_, ()>, Answer> {
        match self.reading.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => {
                Err(Answer::error(StatusCode::SERVICE_UNAVAILABLE, BUSY))
            }
        }
    }

    /// Answers a request of the route `op`, from the user `who`. It waits for the search process.
    pub fn handle(&self, op: Op, req: &Req, who: &Who, cx: &Cx<'_>) -> Answer {
        match op {
            Op::Search => self.search(&req.query, who, cx),
        }
    }

    fn search(&self, query: &str, who: &Who, cx: &Cx<'_>) -> Answer {
        let request = match parse(query) {
            Ok(request) => request,
            Err(words) => return Answer::error(StatusCode::BAD_REQUEST, words),
        };
        let _running = match self.running() {
            Ok(guard) => guard,
            Err(answer) => return answer,
        };
        let searched = self.client.search(&request);
        let (outcome, reason) = match &searched {
            Searched::Page(_) => (Outcome::Ok, None),
            Searched::Failed(failure) => (Outcome::Failed, Some(failure.word())),
            Searched::Unreachable => (Outcome::Failed, Some("unreachable")),
            Searched::Invalid => (Outcome::Failed, Some("answer")),
        };
        let target = request.names();
        let event = who.event(cx, ACTION, outcome).target(&target);
        let event = match reason {
            Some(reason) => event.reason(reason),
            None => event,
        };
        // The records are not given when the line that says they were searched cannot be written.
        if self.audit.write(&event).is_err() {
            return Answer::unavailable();
        }
        match searched {
            Searched::Page(page) => page_answer(page),
            Searched::Failed(failure) => {
                Answer::error(StatusCode::SERVICE_UNAVAILABLE, failure_words(failure))
            }
            Searched::Unreachable => Answer::error(StatusCode::SERVICE_UNAVAILABLE, UNREACHABLE),
            Searched::Invalid => Answer::error(StatusCode::SERVICE_UNAVAILABLE, INVALID),
        }
    }
}

#[cfg(test)]
mod tests;
