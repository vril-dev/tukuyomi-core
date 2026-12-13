//! The reading of the status listener of the proxy, as the notification process takes it: two requests on two
//! connections (`/readyz`, then `/metrics`), which together are one observation.
//!
//! The reader is made for the pages of this proxy and checks them close: HTTP/1.1, one `Content-Length` and nothing that
//! codes the body, the body of exactly that length (a page that goes on, or stops short, is refused), 8 KiB and 32 fields
//! of head, 64 bytes of `/readyz` and 4 MiB of `/metrics` (lines of at most 1,024 bytes, at most 32,768 of them). Of the
//! text of `/metrics` it looks at the samples that it counts and no other. A line that has the name of one of them and is
//! not in its form is not a line to skip: it makes the observation a failure. Nothing that was read is put in an
//! error, and nothing that failed is told apart: the whole observation either reads, or does not.
//!
//! A failed observation is `Unreadable`; two in a row make the status unreadable (`state`). The observation takes at
//! most 5 seconds in all, and does not try again before the next time.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

/// The time of one observation, both requests included.
const TIME: Duration = Duration::from_secs(5);
const HEAD_MOST: usize = 8 * 1024;
const FIELDS_MOST: usize = 32;
const READY_MOST: usize = 64;
const METRICS_MOST: usize = 4 * 1024 * 1024;
const LINE_MOST: usize = 1024;
const LINES_MOST: usize = 32_768;

/// The counters of the refusals that are counted: what a rule blocked, what the policy of the whole proxy and of its
/// hosts refused (the access lists and the rate limits), and, where the proxy has them, what the reputation list
/// refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Counters {
    pub(super) block: u64,
    pub(super) access: u64,
    pub(super) rate_limit: u64,
    pub(super) reputation: Option<u64>,
}

/// What one observation found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Observed {
    /// Both pages were read and agree that the proxy serves: `up` is whether the inspection of every engine is ready.
    Normal {
        start: u64,
        up: bool,
        counters: Counters,
    },
    /// The proxy says that it is starting, or that it is stopping.
    Starting,
    Stopping,
    /// A page was not read, or the pages do not agree, or the proxy says something that is not known.
    Unreadable,
}

/// The answer of `/readyz`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Readyz {
    Ready,
    InspectorDown,
    Starting,
    Stopping,
}

/// The samples that are counted, of the text of `/metrics`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Metrics {
    start: u64,
    up: bool,
    counters: Counters,
}

/// One observation of the proxy whose status listener is at `listen`.
pub(super) async fn observe(listen: SocketAddr) -> Observed {
    let end = Instant::now() + TIME;
    let ready = get(listen, "/readyz", READY_MOST, end).await;
    // No connection is begun after the time of the observation is over.
    let metrics = if Instant::now() < end {
        get(listen, "/metrics", METRICS_MOST, end).await
    } else {
        None
    };
    combine(ready, metrics)
}

/// The observation that the answers make. `ready` is the status and the body of `/readyz`.
fn combine(ready: Option<(u16, Vec<u8>)>, metrics: Option<(u16, Vec<u8>)>) -> Observed {
    let ready = ready.and_then(|(status, body)| match (status, body.as_slice()) {
        (200, b"ready") => Some(Readyz::Ready),
        (503, b"inspector down") => Some(Readyz::InspectorDown),
        (503, b"starting") => Some(Readyz::Starting),
        (503, b"stopping") => Some(Readyz::Stopping),
        _ => None,
    });
    let metrics = metrics.and_then(|(status, body)| {
        (status == 200)
            .then_some(body)
            .and_then(|body| parse(&body))
    });
    match (ready, metrics) {
        (Some(Readyz::Ready), Some(m)) if m.up => Observed::Normal {
            start: m.start,
            up: true,
            counters: m.counters,
        },
        (Some(Readyz::InspectorDown), Some(m)) if !m.up => Observed::Normal {
            start: m.start,
            up: false,
            counters: m.counters,
        },
        (Some(Readyz::Starting), Some(_)) => Observed::Starting,
        (Some(Readyz::Stopping), Some(_)) => Observed::Stopping,
        _ => Observed::Unreadable,
    }
}

/// The status and the body of the page `path` of the listener, read before `end`, or `None` for any fault.
async fn get(listen: SocketAddr, path: &str, most: usize, end: Instant) -> Option<(u16, Vec<u8>)> {
    let mut stream = timeout_at(end, TcpStream::connect(listen))
        .await
        .ok()?
        .ok()?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    timeout_at(end, stream.write_all(request.as_bytes()))
        .await
        .ok()?
        .ok()?;
    timeout_at(end, page(&mut stream, most)).await.ok()?
}

/// The answer on `stream`: its head, and a body of the length that the head says, which is at most `most`.
async fn page(stream: &mut TcpStream, most: usize) -> Option<(u16, Vec<u8>)> {
    let mut head = Vec::with_capacity(HEAD_MOST);
    let mut chunk = [0u8; 4096];
    let (status, length, used) = loop {
        let mut fields = [httparse::EMPTY_HEADER; FIELDS_MOST];
        let mut response = httparse::Response::new(&mut fields);
        match response.parse(&head) {
            Ok(httparse::Status::Complete(used)) => {
                let length = length_of(&response, most)?;
                break (response.code?, length, used);
            }
            Ok(httparse::Status::Partial) => {}
            Err(_) => return None,
        }
        if head.len() >= HEAD_MOST {
            return None;
        }
        let want = chunk.len().min(HEAD_MOST - head.len());
        match stream.read(&mut chunk[..want]).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => head.extend_from_slice(&chunk[..n]),
        }
    };
    let mut body = head.split_off(used);
    if body.len() > length {
        return None;
    }
    body.reserve(length - body.len());
    while body.len() < length {
        let want = chunk.len().min(length - body.len());
        match stream.read(&mut chunk[..want]).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    // The page is over: the other end has nothing more to say, and says so by closing.
    match stream.read(&mut chunk[..1]).await {
        Ok(0) => Some((status, body)),
        _ => None,
    }
}

/// The length that the head of `response` says, if it is HTTP/1.1 with one `Content-Length` of at most `most` and no
/// coding of the body.
fn length_of(response: &httparse::Response<'_, '_>, most: usize) -> Option<usize> {
    if response.version != Some(1) {
        return None;
    }
    let mut length = None;
    for field in response.headers.iter() {
        let name = field.name;
        if name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-encoding")
        {
            return None;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some()
                || field.value.is_empty()
                || !field.value.iter().all(u8::is_ascii_digit)
            {
                return None;
            }
            length = Some(
                std::str::from_utf8(field.value)
                    .ok()?
                    .parse::<usize>()
                    .ok()?,
            );
        }
    }
    length.filter(|length| *length <= most)
}

/// The counted samples of the text of `/metrics`, or `None` when the text is not in the form that is taken.
fn parse(body: &[u8]) -> Option<Metrics> {
    let text = std::str::from_utf8(body).ok()?;
    let (mut start, mut up) = (None, None);
    let (mut block, mut access, mut rate_limit, mut reputation) = (None, None, None, None);
    let mut lines = 0usize;
    for line in text.split_terminator('\n') {
        lines += 1;
        if lines > LINES_MOST || line.len() > LINE_MOST {
            return None;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (slot, value) = if let Some(rest) = sample(line, "tukuyomi_start_time_seconds") {
            (&mut start, whole(rest)?)
        } else if let Some(rest) = sample(line, "tukuyomi_inspector_up") {
            let value = whole(rest)?;
            (&mut up, (value <= 1).then_some(value)?)
        } else if let Some(rest) = sample(line, "tukuyomi_waf_rule_hits_total") {
            match labelled(rest, "decision")? {
                ("block", rest) => (&mut block, whole(rest)?),
                _ => continue,
            }
        } else if let Some(rest) = sample(line, "tukuyomi_policy_refusals_total") {
            match labelled(rest, "policy")? {
                ("access", rest) => (&mut access, whole(rest)?),
                ("rate_limit", rest) => (&mut rate_limit, whole(rest)?),
                ("reputation", rest) => (&mut reputation, whole(rest)?),
                _ => continue,
            }
        } else {
            continue;
        };
        if slot.replace(value).is_some() {
            return None;
        }
    }
    Some(Metrics {
        start: start?,
        up: up? == 1,
        counters: Counters {
            block: block?,
            access: access?,
            rate_limit: rate_limit?,
            reputation,
        },
    })
}

/// What the process reads of the page of `/metrics` that the proxy writes (the `render` of the page, which tests it with
/// this): whether the inspection is up, the counts of the rule blocks, the `access` and the `rate_limit`, and the count
/// of the reputation, which the page may leave out. `None` when the page is not one that is taken.
#[cfg(test)]
pub(in crate::run) fn read_page(text: &str) -> Option<(bool, [u64; 3], Option<u64>)> {
    let metrics = parse(text.as_bytes())?;
    let counters = metrics.counters;
    Some((
        metrics.up,
        [counters.block, counters.access, counters.rate_limit],
        counters.reputation,
    ))
}

/// What follows the name `name` on `line`, if the line is a sample of that family: the name is followed by `{` or by
/// a space, so that a longer name is another family.
fn sample<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(name)?;
    rest.starts_with(['{', ' ']).then_some(rest)
}

/// The value of the one label `key` that `rest` starts with (`{key="value"} ...`), and what follows the closing brace.
/// The value has no backslash and no quote in it.
fn labelled<'a>(rest: &'a str, key: &str) -> Option<(&'a str, &'a str)> {
    let rest = rest
        .strip_prefix('{')?
        .strip_prefix(key)?
        .strip_prefix("=\"")?;
    let (value, rest) = rest.split_once('"')?;
    let rest = rest.strip_prefix('}')?;
    (!value.contains('\\')).then_some((value, rest))
}

/// The value that `rest` is a space and: 1 to 20 decimal digits that fit a `u64`, and no more.
fn whole(rest: &str) -> Option<u64> {
    let digits = rest.strip_prefix(' ')?;
    if !(1..=20).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

#[cfg(test)]
mod tests;
