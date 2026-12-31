//! The answer of the search process to a search (see the parent module for the request): the header line, and the
//! lines of the records.
//!
//! The header is one line of JSON. `{"result":"ok","count":<n>,"next":<place>,"latest":<time>}` is a search that was
//! carried out: `count` is the number of the lines that follow it, `next` is `null` when the whole range was searched
//! and else `{"ts":"<time>","id":"<number>"}`, the place that the next request goes on from (the time and the number of
//! the last record that was answered, or the time down to which the slices were read when the search ended between two
//! of them), and `latest` is the time of the newest record that the table has (`null` for an empty table), which tells
//! how far behind the shipper is. `{"result":"error","reason":"<word>"}` is a search that was not (`Failure`).
//!
//! Each line after the header is one record, as the shipper stored it (it has no line feed in it), newest first, and
//! ends with a line feed. The reader checks all of it: a header of the forms above, `count` of 500 or less, exactly
//! that many lines, none longer than `LINE_MAX` and all of them text, at most `ANSWER_BYTES` of them, and nothing after
//! them. An answer that is not so is not the answer of the search process.

use serde::{Deserialize, Serialize};

use super::{ANSWER_BYTES, LINE_MAX, Micros, Position, ROWS};

/// The longest header in bytes, its line feed included. The longest one that is written is under 200.
pub const HEAD_MAX: usize = 512;

/// Why a search was not carried out. Each is a word of the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The request was refused when the search process checked it again.
    BadRequest,
    /// The database cannot be reached (also: its certificate is not accepted, or no authorities can be read).
    Connect,
    /// The database refused the login of the connection string.
    Login,
    /// A statement did not end in the time the database has for it.
    Timeout,
    /// The layout of the tables is newer than this program.
    Newer,
    /// The tables are not there, or no layout is recorded.
    Missing,
    /// The database refused or failed a request in any other way.
    Failed,
}

impl Failure {
    pub const ALL: [Failure; 7] = [
        Failure::BadRequest,
        Failure::Connect,
        Failure::Login,
        Failure::Timeout,
        Failure::Newer,
        Failure::Missing,
        Failure::Failed,
    ];

    pub const fn word(self) -> &'static str {
        match self {
            Failure::BadRequest => "bad request",
            Failure::Connect => "connect",
            Failure::Login => "login",
            Failure::Timeout => "timeout",
            Failure::Newer => "newer",
            Failure::Missing => "missing",
            Failure::Failed => "failed",
        }
    }

    fn from_word(word: &str) -> Option<Failure> {
        Failure::ALL
            .into_iter()
            .find(|failure| failure.word() == word)
    }
}

/// The records of a search that was carried out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    /// The records, newest first, each as it is stored.
    pub lines: Vec<String>,
    /// Where the next request goes on from; none when the whole range was searched.
    pub next: Option<Position>,
    /// The time of the newest record of the table.
    pub latest: Option<Micros>,
}

/// An answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Page(Page),
    Failed(Failure),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Place {
    ts: String,
    id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Done {
    result: String,
    count: usize,
    #[serde(deserialize_with = "Option::deserialize")]
    next: Option<Place>,
    #[serde(deserialize_with = "Option::deserialize")]
    latest: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Refused {
    result: String,
    reason: String,
}

/// The bytes of the answer: the header and the lines of the page, or the header of the failure.
pub fn encode(reply: &Reply) -> Vec<u8> {
    match reply {
        Reply::Failed(failure) => {
            let head = Refused {
                result: "error".to_owned(),
                reason: failure.word().to_owned(),
            };
            let mut bytes = serde_json::to_vec(&head).unwrap_or_default();
            bytes.push(b'\n');
            bytes
        }
        Reply::Page(page) => {
            let head = Done {
                result: "ok".to_owned(),
                count: page.lines.len(),
                next: page.next.map(|next| Place {
                    ts: next.ts.text(),
                    id: next.id.to_string(),
                }),
                latest: page.latest.map(Micros::text),
            };
            let mut bytes = serde_json::to_vec(&head).unwrap_or_default();
            bytes.push(b'\n');
            for line in &page.lines {
                bytes.extend_from_slice(line.as_bytes());
                bytes.push(b'\n');
            }
            bytes
        }
    }
}

/// The most bytes an answer has: the header, and `ROWS` lines with their line feeds.
pub const ANSWER_MAX: usize = HEAD_MAX + ANSWER_BYTES + ROWS;

/// The answer in `bytes`. None: it is not the answer of the search process (see the module comment).
pub fn parse(bytes: &[u8]) -> Option<Reply> {
    if bytes.len() > ANSWER_MAX {
        return None;
    }
    let end = bytes.iter().position(|&b| b == b'\n')?;
    if end >= HEAD_MAX {
        return None;
    }
    let (head, rest) = (&bytes[..end], &bytes[end + 1..]);
    let value: serde_json::Value = serde_json::from_slice(head).ok()?;
    match value.get("result")?.as_str()? {
        "error" => {
            let refused: Refused = serde_json::from_value(value).ok()?;
            if !rest.is_empty() {
                return None;
            }
            Failure::from_word(&refused.reason).map(Reply::Failed)
        }
        "ok" => {
            let done: Done = serde_json::from_value(value).ok()?;
            if done.count > ROWS || rest.len() > ANSWER_BYTES + ROWS {
                return None;
            }
            let next = match done.next {
                None => None,
                Some(place) => {
                    let id = place.id.as_str();
                    if id.is_empty() || id.len() > 19 || !id.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    Some(Position {
                        ts: Micros::parse(&place.ts)?,
                        id: id.parse().ok()?,
                    })
                }
            };
            let latest = match done.latest {
                None => None,
                Some(text) => Some(Micros::parse(&text)?),
            };
            let lines = lines(rest, done.count)?;
            Some(Reply::Page(Page {
                lines,
                next,
                latest,
            }))
        }
        _ => None,
    }
}

/// The `count` lines of `rest`, each ended by its line feed and with no other line feed in it.
fn lines(rest: &[u8], count: usize) -> Option<Vec<String>> {
    if count == 0 {
        return rest.is_empty().then(Vec::new);
    }
    let text = std::str::from_utf8(rest.strip_suffix(b"\n")?).ok()?;
    let lines: Vec<&str> = text.split('\n').collect();
    let total: usize = lines.iter().map(|line| line.len()).sum();
    (lines.len() == count
        && total <= ANSWER_BYTES
        && lines
            .iter()
            .all(|line| !line.is_empty() && line.len() <= LINE_MAX))
    .then(|| lines.into_iter().map(str::to_owned).collect())
}

#[cfg(test)]
mod tests;
