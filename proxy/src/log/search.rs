//! The search of the records in the database: what the admin process asks of the search process of the records
//! shipper (`tukuyomi-records-ship search`) over a Unix socket, and what that process answers. Both processes read
//! this module, so the two sides check a request by the same rules. The admin process never sees the connection
//! string, a statement or a message of the database; the search process never trusts what the admin process sends,
//! and checks every value again.
//!
//! A connection is one search: the client sends one line of JSON (at most `REQUEST_MAX` bytes with its line feed) and
//! waits; the search process answers and closes. The line has exactly the keys of `Wire`, all of them present (`null`
//! for a filter that is not used, and `ruled` is a flag): `op` (`search`), `from` and `to` (the first and the last time
//! wanted, see `time`), `type`, `class`, `status`, `rule`, `id`, `client`, `generation` and `engine` (the filters of
//! the search of the record files, with the same forms; `rule` matches the verdict of a record or any of the rules
//! that matched), `ruled` (only the requests that a rule blocked or would have blocked) and, together or not at all,
//! `after_ts` and `after_id`, the position that an earlier answer gave: the search goes on with the records before it.
//! The values are text, even the numbers.
//!
//! The range is `from` to `to`, at most `RANGE_MAX` long, and is needed: the one search that has none is the one that
//! names a request (`id` with neither `from` nor `to`). A position, if there is one, is in the range.
//!
//! The answer (see `answer`) is a header line of JSON and the lines of the records, newest first, each as it is
//! stored. The search reads the range from its new end in slices of `SLICE`, and stops when it has `ROWS` records or
//! `ANSWER_BYTES` of them, or when `BUDGET` has passed since it began, and then says where it stopped (`next`): where
//! the next request has to go on. A search that finds nothing in the time it has is answered all the same, with a
//! position that is further back.

pub mod answer;
pub mod time;

use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tukuyomi_kernel::Engine;

pub use self::answer::{Failure, Page, Reply};
pub use self::time::Micros;

/// The most records of an answer. It is the number that the search of the record files gives, so the screens take
/// both alike.
pub const ROWS: usize = 500;
/// The most bytes of the lines of an answer: 500 records of the longest line a proxy writes, `RECORD_MAX`.
pub const ANSWER_BYTES: usize = 2 << 20;
/// The longest line of an answer in bytes, a line feed not counted: 3 times `RECORD_MAX`, for a line that is not
/// UTF-8 is stored with U+FFFD, which takes 3 bytes, in place of each bad byte. A longer line is not sent.
pub const LINE_MAX: usize = 3 * 4096;
/// The longest request in bytes, its line feed included. A request that has every key at its longest is under 600.
pub const REQUEST_MAX: usize = 1024;
/// The longest range of a search.
pub const RANGE_MAX: i64 = 31 * time::DAY;
/// The length of a slice of the range, which is read by one statement of the database.
pub const SLICE: i64 = 6 * time::HOUR;
/// The time after which a search that has read a slice does not read another.
pub const BUDGET: Duration = Duration::from_secs(5);
/// The time the database has for one statement. Only a slice that takes longer is a failure of the search.
pub const STATEMENT: Duration = Duration::from_secs(10);

/// The types of record there are (the search of the record files takes the same).
const TYPES: [&str; 6] = [
    "request",
    "connection",
    "tunnel",
    "line",
    "audit",
    "dropped",
];
/// The longest `id` (the number of a request) in bytes.
const ID_MAX: usize = 40;

/// The sentences that say why a request is refused. The admin API gives them as they are.
pub mod refusal {
    pub const FIELD: &str = "a value of the query is not of the form of its field";
    pub const NO_FROM: &str = "from is needed unless the search is by id alone";
    pub const NO_RANGE: &str = "from and to of the query go together";
    pub const BACKWARDS: &str = "to is before from";
    pub const LONG: &str = "the range of the search is longer than 31 days";
    pub const AFTER: &str = "after_ts and after_id of the query go together";
    pub const OUTSIDE: &str = "the position to continue from is not in the range of the search";
}

/// A request as it is on the line: the keys are all there, and the values are text until they are checked.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wire {
    pub op: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub from: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub to: Option<String>,
    #[serde(rename = "type", deserialize_with = "Option::deserialize")]
    pub kind: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub class: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub status: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub rule: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub id: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub client: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub generation: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub engine: Option<String>,
    pub ruled: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    pub after_ts: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub after_id: Option<String>,
}

/// What the records must have. The values are checked and in the form the database holds them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub kind: Option<String>,
    pub class: Option<String>,
    pub status: Option<i32>,
    pub rule: Option<i64>,
    pub id: Option<String>,
    pub client: Option<String>,
    pub generation: Option<String>,
    pub engine: Option<String>,
    pub ruled: bool,
}

/// A place in the records, newest first: the time and the number of a record. The search goes on with the records
/// that come after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    pub ts: Micros,
    pub id: i64,
}

/// A search, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The first and the last time wanted; none for a search by `id` alone.
    pub range: Option<(Micros, Micros)>,
    pub filter: Filter,
    pub after: Option<Position>,
}

/// `value` if it is 1 to `longest` bytes of the characters that `allowed` takes.
fn token(value: &str, longest: usize, allowed: impl Fn(u8) -> bool) -> Option<&str> {
    (!value.is_empty() && value.len() <= longest && value.bytes().all(allowed)).then_some(value)
}

fn digits(value: &str, longest: usize) -> Option<&str> {
    token(value, longest, |b| b.is_ascii_digit())
}

/// The value that `parse` makes of `value`, if there is one; the refusal if it makes none.
fn field<T>(
    value: &Option<String>,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<Option<T>, &'static str> {
    value
        .as_deref()
        .map(|text| parse(text).ok_or(refusal::FIELD))
        .transpose()
}

/// The filters of `wire`, checked as the search of the record files checks them.
fn filter(wire: &Wire) -> Result<Filter, &'static str> {
    let word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-';
    let hexadecimal = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    Ok(Filter {
        kind: field(&wire.kind, |text| {
            TYPES
                .iter()
                .find(|kind| **kind == text)
                .map(|kind| (*kind).to_owned())
        })?,
        class: field(&wire.class, |text| token(text, 32, word).map(str::to_owned))?,
        status: field(&wire.status, |text| digits(text, 3)?.parse().ok())?,
        rule: field(&wire.rule, |text| {
            token(text, 20, |b| b.is_ascii_digit() || b == b'-')?
                .parse()
                .ok()
        })?,
        id: field(&wire.id, |text| {
            token(text, ID_MAX, |b| hexadecimal(b) || b == b'-').map(str::to_owned)
        })?,
        client: field(&wire.client, |text| {
            let client: IpAddr = text.parse().ok()?;
            Some(client.to_canonical().to_string())
        })?,
        // A record shows the first 8 bytes of the generation.
        generation: field(&wire.generation, |text| {
            let digits = token(text, 64, hexadecimal)?;
            (digits.len() == 16 || digits.len() == 64).then(|| digits[..16].to_owned())
        })?,
        engine: field(&wire.engine, |text| {
            Engine::parse(text).map(|engine| engine.name().to_owned())
        })?,
        ruled: wire.ruled,
    })
}

impl Request {
    /// The search that `wire` asks for, or the sentence that says why it is refused (see `refusal`).
    pub fn from_wire(wire: &Wire) -> Result<Request, &'static str> {
        if wire.op != "search" {
            return Err(refusal::FIELD);
        }
        // The range is in milliseconds, as the search of the record files has it: a record has the time that the proxy wrote.
        let instant = |text: &str| Micros::parse(text).map(Micros::floor_millis);
        let (from, to) = (field(&wire.from, instant)?, field(&wire.to, instant)?);
        let filter = filter(wire)?;
        let range = match (from, to) {
            (Some(from), Some(to)) => {
                if to < from {
                    return Err(refusal::BACKWARDS);
                }
                if to.since(from) > RANGE_MAX {
                    return Err(refusal::LONG);
                }
                Some((from, to))
            }
            (None, Some(_)) => return Err(refusal::NO_RANGE),
            (Some(_), None) => return Err(refusal::NO_RANGE),
            (None, None) if filter.id.is_none() => return Err(refusal::NO_FROM),
            (None, None) => None,
        };
        let after = match (&wire.after_ts, &wire.after_id) {
            (None, None) => None,
            (Some(ts), Some(id)) => {
                let ts = Micros::parse(ts).ok_or(refusal::FIELD)?;
                let id = digits(id, 19)
                    .and_then(|digits| digits.parse::<i64>().ok())
                    .ok_or(refusal::FIELD)?;
                if range.is_some_and(|(from, to)| ts < from || ts > to) {
                    return Err(refusal::OUTSIDE);
                }
                Some(Position { ts, id })
            }
            _ => return Err(refusal::AFTER),
        };
        Ok(Request {
            range,
            filter,
            after,
        })
    }

    /// The names of the fields that the request uses, in a fixed order, separated by commas: `from,to,client`, and
    /// `after` for a request that goes on from a position. Never their values: this is what the audit log and the log
    /// of the search process say of a search.
    pub fn names(&self) -> String {
        let f = &self.filter;
        let mut names = Vec::new();
        if self.range.is_some() {
            names.extend(["from", "to"]);
        }
        for (used, name) in [
            (f.kind.is_some(), "type"),
            (f.class.is_some(), "class"),
            (f.status.is_some(), "status"),
            (f.rule.is_some(), "rule"),
            (f.id.is_some(), "id"),
            (f.client.is_some(), "client"),
            (f.generation.is_some(), "generation"),
            (f.engine.is_some(), "engine"),
            (f.ruled, "ruled"),
            (self.after.is_some(), "after"),
        ] {
            if used {
                names.push(name);
            }
        }
        names.join(",")
    }

    /// The request as the line that the search process reads, with its line feed.
    pub fn to_line(&self) -> String {
        let f = &self.filter;
        let wire = Wire {
            op: "search".to_owned(),
            from: self.range.map(|(from, _)| from.text()),
            to: self.range.map(|(_, to)| to.text()),
            kind: f.kind.clone(),
            class: f.class.clone(),
            status: f.status.map(|status| status.to_string()),
            rule: f.rule.map(|rule| rule.to_string()),
            id: f.id.clone(),
            client: f.client.clone(),
            generation: f.generation.clone(),
            engine: f.engine.clone(),
            ruled: f.ruled,
            after_ts: self.after.map(|after| after.ts.text()),
            after_id: self.after.map(|after| after.id.to_string()),
        };
        let mut line = serde_json::to_string(&wire).unwrap_or_default();
        line.push('\n');
        line
    }

    /// The request that the line (without its line feed) holds, or the sentence that says why it is refused.
    pub fn from_line(line: &[u8]) -> Result<Request, &'static str> {
        let wire: Wire = serde_json::from_slice(line).map_err(|_| refusal::FIELD)?;
        Request::from_wire(&wire)
    }
}

#[cfg(test)]
mod tests;
