//! The copies of the requests that a rule blocked, or matched while the rules only detect, and the thread that writes
//! them to a file of their own (the `capture` object of the configuration, see `config`).
//!
//! A request side hands over a request with `Captures::offer` and never waits: the copy goes into a queue with
//! `try_send`, and one that does not fit is dropped and counted (`Captures::dropped`). The queue holds at most
//! `CAPTURE_QUEUE` copies and `queue_bytes` bytes of them. `offer` looks at the bytes first and copies nothing for a
//! request that does not fit; for one that does, the bytes are counted when the copy is queued and given back when the
//! writer takes it out of the queue. What is copied is only what the line shows: the method, the target, the names and
//! values of the fields in the order the rules saw them, and the first `body_bytes` bytes of the inspected body, each
//! in a buffer of its own, so that what is counted is what is held, and the copy points into no buffer of the request.
//! The value of a field in `redact_headers` is not copied at all, and nor is a body whose `Content-Type` is in
//! `redact_body_types`. The copy has no `Debug`: it is made of what a client sent.
//!
//! The writer is a thread of its own, apart from the logger, and the lines it writes are not sent to the standard
//! error nor to the record file, so a disk that is slow or full for the copies stops nothing else, and the request side
//! is the same whether the writer is quick or not. The writer encodes a copy on its own thread and writes the line to
//! the capture file (`RecordFile::open_capture`: `capture.log` and the files that a rotation makes of it) in one write.
//! A line of `CAPTURE_MAX` bytes or more, with its line feed, is dropped and counted like a copy that found no room. A
//! write that fails loses its line and is counted apart (`Captures::write_errors`); the file is opened again a second
//! after a failure by the next line, as for the record file. A file that has a sync interval is synced when its oldest
//! line has waited that long, and when `flush` is asked for.
//!
//! Every line is one JSON object whose first two fields are `ts` (when the verdict came) and `type` (`capture`); then
//! come the fields in the order they are declared here, and a field that has no value is left out. `id`, `conn`,
//! `listener`, `proto`, `tls` and `client` are those of the `request` line of the record, so that the two are joined by
//! `id`; so are `rule`, `rules`, `rules_more`, `severity`, `score`, `mode`, `engine` and `generation`. `verdict` is
//! `block` or `detect`. The text of the request (`method`, `target`, the names and the values of the fields) is written
//! as the record writes the text of a request, every byte outside 0x21 to 0x7e and `"` and `\` as `%XX` in upper-case
//! hexadecimal, and a `%` as `%25` as well (the record keeps a `%`), so that a reader gets the bytes that were received
//! back from the line. `headers` is a list of `[name, value]` in the order the rules saw them, and the value of a field
//! that is not kept is `[REDACTED]`. `body_base64` is the kept part of the body in the standard alphabet with padding.
//! `body_truncated` is true when the body is longer than what is shown (it goes on after the inspected bytes, or it has
//! more than `body_bytes`), `body_redacted` when its type is one that is not kept, and `body_gunzipped` when the bytes
//! shown are what a gzip body decoded to.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use serde::Serialize;
use tukuyomi_kernel::Matched;

use super::LOG_QUEUE;
use super::record::{Framed, HEX};
use super::sink::RecordFile;
use super::time::rfc3339;
use crate::acme::base64;
use crate::config::{Capture, REDACTED};

/// Copies the queue holds; a copy sent to a full queue is dropped and counted.
pub const CAPTURE_QUEUE: usize = LOG_QUEUE;
/// Longest line in bytes, its line feed included.
pub const CAPTURE_MAX: usize = 2 * 1024 * 1024;

/// A request as the rules judged it, with what a copy of it is made of. Nothing here is kept: `offer` copies what the
/// line shows.
pub struct Judged<'a> {
    pub id: &'a str,
    pub conn: u64,
    pub listener: usize,
    pub proto: &'static str,
    pub tls: bool,
    pub client: IpAddr,
    /// `block` or `detect`.
    pub verdict: &'static str,
    pub rule: i64,
    pub matched: Matched,
    pub mode: &'static str,
    pub engine: &'static str,
    pub generation: [u8; 32],
    pub method: &'a [u8],
    pub target: &'a [u8],
    /// The fields as the rules saw them, in their order.
    pub headers: &'a [(Bytes, Bytes)],
    /// The body as the rules saw it: the inspected bytes, a gzip body decoded.
    pub body: &'a [u8],
    /// The body goes on after `body`.
    pub cut: bool,
    /// `body` is what a gzip body decoded to.
    pub gunzipped: bool,
}

/// A copy of a request as it waits in the queue.
struct Captured {
    at: SystemTime,
    id: String,
    conn: u64,
    listener: usize,
    proto: &'static str,
    tls: bool,
    client: IpAddr,
    verdict: &'static str,
    rule: i64,
    matched: Matched,
    mode: &'static str,
    engine: &'static str,
    generation: [u8; 32],
    method: Vec<u8>,
    target: Vec<u8>,
    /// The name and the value of each field; none for a value that is not kept.
    headers: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    /// The kept part of the body, if there is one.
    body: Option<Vec<u8>>,
    truncated: bool,
    redacted: bool,
    gunzipped: bool,
}

impl Captured {
    /// The bytes that the copy holds of the request: the ones that the queue counts.
    fn bytes(&self) -> usize {
        let fields: usize = self
            .headers
            .iter()
            .map(|(name, value)| name.len() + value.as_ref().map_or(0, Vec::len))
            .sum();
        self.method.len() + self.target.len() + fields + self.body.as_ref().map_or(0, Vec::len)
    }
}

/// What a copy of one request keeps of it, found before anything is copied.
struct Plan {
    /// The bytes of the copy (see `Captured::bytes`).
    bytes: usize,
    /// The bytes of the body that are kept.
    body: usize,
    redacted: bool,
    truncated: bool,
}

/// What the writer takes from the queue.
enum Item {
    Capture(Box<Captured>),
    /// A marker: the writer answers on the channel once every copy queued before it is written.
    Flush(SyncSender<()>),
}

/// The bytes that the queue holds, and the copies that could not be written.
struct Counts {
    /// The bytes of the copies in the queue.
    held: AtomicUsize,
    /// Copies that found no room (in the queue or in its bytes), found no writer, or were too long once encoded.
    dropped: AtomicU64,
    /// Lines that the file did not take, and syncs of it that failed.
    write_errors: AtomicU64,
}

impl Counts {
    /// Takes `bytes` of the `limit` if they are free.
    fn take_bytes(&self, bytes: usize, limit: usize) -> bool {
        self.held
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                held.checked_add(bytes).filter(|&sum| sum <= limit)
            })
            .is_ok()
    }

    /// Gives `bytes` back.
    fn give_bytes(&self, bytes: usize) {
        let _ = self
            .held
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                Some(held.saturating_sub(bytes))
            });
    }

    fn drop_one(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// A handle to the capture queue. Sending never waits.
#[derive(Clone)]
pub struct Captures {
    queue: SyncSender<Item>,
    counts: Arc<Counts>,
    config: Arc<Capture>,
}

impl Captures {
    /// Copies `request` into the queue, without waiting. False: it is not in the queue and was counted as dropped: the
    /// queue is full or has no room for its bytes, or the writer is gone.
    pub fn offer(&self, request: &Judged<'_>) -> bool {
        let plan = self.plan(request);
        if !self.counts.take_bytes(plan.bytes, self.config.queue_bytes) {
            self.counts.drop_one();
            return false;
        }
        let copy = Box::new(self.copy(request, &plan));
        if self.queue.try_send(Item::Capture(copy)).is_err() {
            self.counts.give_bytes(plan.bytes);
            self.counts.drop_one();
            return false;
        }
        true
    }

    /// Whether the value of the field `name` is not kept.
    fn redacts(&self, name: &[u8]) -> bool {
        self.config
            .redact_headers
            .iter()
            .any(|redacted| redacted.as_bytes().eq_ignore_ascii_case(name))
    }

    /// Whether the body of the request is of a type that is not kept: the `Content-Type` field, its parameters left
    /// out, ASCII case ignored.
    fn redacts_body(&self, headers: &[(Bytes, Bytes)]) -> bool {
        headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(b"content-type"))
            .any(|(_, value)| {
                let kind = value.split(|&b| b == b';').next().unwrap_or_default();
                let kind = kind.trim_ascii();
                self.config
                    .redact_body_types
                    .iter()
                    .any(|redacted| redacted.as_bytes().eq_ignore_ascii_case(kind))
            })
    }

    /// What a copy of `request` keeps of it, and its bytes, before anything is copied.
    fn plan(&self, request: &Judged<'_>) -> Plan {
        let redacted = !request.body.is_empty() && self.redacts_body(request.headers);
        let body = if redacted {
            0
        } else {
            request.body.len().min(self.config.body_bytes)
        };
        let fields: usize = request
            .headers
            .iter()
            .map(|(name, value)| name.len() + if self.redacts(name) { 0 } else { value.len() })
            .sum();
        Plan {
            bytes: request
                .method
                .len()
                .saturating_add(request.target.len())
                .saturating_add(fields)
                .saturating_add(body),
            body,
            redacted,
            truncated: !redacted && (request.cut || request.body.len() > body),
        }
    }

    /// The copy of `request` that `plan` describes: every byte in a buffer of its own.
    fn copy(&self, request: &Judged<'_>, plan: &Plan) -> Captured {
        let body = (plan.body > 0).then(|| request.body[..plan.body].to_vec());
        Captured {
            at: SystemTime::now(),
            id: request.id.to_string(),
            conn: request.conn,
            listener: request.listener,
            proto: request.proto,
            tls: request.tls,
            client: request.client,
            verdict: request.verdict,
            rule: request.rule,
            matched: request.matched,
            mode: request.mode,
            engine: request.engine,
            generation: request.generation,
            method: request.method.to_vec(),
            target: request.target.to_vec(),
            headers: request
                .headers
                .iter()
                .map(|(name, value)| {
                    let kept = (!self.redacts(name)).then(|| value.to_vec());
                    (name.to_vec(), kept)
                })
                .collect(),
            gunzipped: request.gunzipped && body.is_some(),
            body,
            truncated: plan.truncated,
            redacted: plan.redacted,
        }
    }

    /// Copies dropped so far.
    pub fn dropped(&self) -> u64 {
        self.counts.dropped.load(Ordering::Relaxed)
    }

    /// Lines that could not be written to the file so far, and syncs of it that failed.
    pub fn write_errors(&self) -> u64 {
        self.counts.write_errors.load(Ordering::Relaxed)
    }

    /// Asks the writer to write what it has; true if it answered within `wait`. A marker that does not fit into the
    /// queue, a queue without a writer and a `wait` that overflows the clock all give false at once.
    pub fn flush(&self, wait: Duration) -> bool {
        let Some(deadline) = Instant::now().checked_add(wait) else {
            return false;
        };
        let (ack, answer) = sync_channel(1);
        if self.queue.try_send(Item::Flush(ack)).is_err() {
            return false;
        }
        answer
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .is_ok()
    }
}

/// An empty queue of `CAPTURE_QUEUE` copies for `config`, and the end of it that the writer reads.
fn open(config: &Capture) -> (Captures, Receiver<Item>) {
    let (queue, items) = sync_channel(CAPTURE_QUEUE);
    let captures = Captures {
        queue,
        counts: Arc::new(Counts {
            held: AtomicUsize::new(0),
            dropped: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
        }),
        config: Arc::new(config.clone()),
    };
    (captures, items)
}

/// Opens the capture file, which is looked at as the record file is (see `sink`), and starts the writer thread. A
/// refusal is a sentence.
pub fn start(config: &Capture) -> Result<Captures, &'static str> {
    let mut file = RecordFile::open_capture(config)?;
    let (captures, items) = open(config);
    let counts = captures.counts.clone();
    thread::Builder::new()
        .name("capture".into())
        .spawn(move || run(&items, &counts, &mut file))
        .map_err(|_| "cannot start the capture thread")?;
    Ok(captures)
}

/// `bytes` as the text of a request is written: every byte outside 0x21 to 0x7e, and `"`, `\` and `%`, as `%XX` in
/// upper-case hexadecimal.
fn percent(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        if (0x21..=0x7e).contains(&byte) && !matches!(byte, b'"' | b'\\' | b'%') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
    out
}

#[derive(Serialize)]
struct CaptureBody<'a> {
    id: &'a str,
    conn: u64,
    listener: usize,
    proto: &'static str,
    tls: bool,
    client: IpAddr,
    verdict: &'static str,
    rule: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    rules: Option<&'a [i64]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rules_more: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    severity: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    score: Option<i32>,
    mode: &'static str,
    engine: &'static str,
    generation: String,
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body_redacted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body_gunzipped: Option<bool>,
}

/// The line of a copy with its line feed, or `None` if it is `CAPTURE_MAX` bytes or more with its line feed.
fn encode(copy: &Captured) -> Option<String> {
    let ts = rfc3339(copy.at);
    let matched = &copy.matched;
    let body = CaptureBody {
        id: &copy.id,
        conn: copy.conn,
        listener: copy.listener,
        proto: copy.proto,
        tls: copy.tls,
        client: copy.client.to_canonical(),
        verdict: copy.verdict,
        rule: copy.rule,
        rules: (!matched.ids().is_empty()).then_some(matched.ids()),
        rules_more: matched.more.then_some(true),
        severity: (matched.severity != Matched::NONE.severity).then_some(matched.severity),
        score: (matched.score > 0).then_some(matched.score),
        mode: copy.mode,
        engine: copy.engine,
        generation: copy
            .generation
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect(),
        method: percent(&copy.method),
        target: percent(&copy.target),
        headers: copy
            .headers
            .iter()
            .map(|(name, value)| {
                let value = value
                    .as_deref()
                    .map_or_else(|| REDACTED.to_string(), percent);
                (percent(name), value)
            })
            .collect(),
        body_base64: copy.body.as_deref().map(base64::standard),
        body_truncated: copy.truncated.then_some(true),
        body_redacted: copy.redacted.then_some(true),
        body_gunzipped: copy.gunzipped.then_some(true),
    };
    let mut line = serde_json::to_string(&Framed {
        ts: &ts,
        kind: "capture",
        body,
    })
    .ok()?;
    if line.len() >= CAPTURE_MAX {
        return None;
    }
    line.push('\n');
    Some(line)
}

/// Makes the lines of the file that are not on the disk yet reach it. A sync that fails is counted with the lines that
/// the file did not take.
fn sync_file(counts: &Counts, file: &mut RecordFile) {
    if !file.sync_pending(Instant::now()) {
        counts.write_errors.fetch_add(1, Ordering::Relaxed);
    }
}

/// The next item of the queue; none when every handle is gone. While the file has lines that wait to be synced, this
/// waits no longer than they may, and syncs when the time comes.
fn next(items: &Receiver<Item>, counts: &Counts, file: &mut RecordFile) -> Option<Item> {
    loop {
        let Some(due) = file.sync_due() else {
            return items.recv().ok();
        };
        let now = Instant::now();
        if due <= now {
            sync_file(counts, file);
            continue;
        }
        match items.recv_timeout(due - now) {
            Ok(item) => return Some(item),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                sync_file(counts, file);
                return None;
            }
        }
    }
}

/// The writer loop: writes every copy in order. It returns when every handle is gone. A failed write loses that line
/// and nothing more.
fn run(items: &Receiver<Item>, counts: &Counts, file: &mut RecordFile) {
    while let Some(item) = next(items, counts, file) {
        match item {
            Item::Capture(copy) => {
                counts.give_bytes(copy.bytes());
                match encode(&copy) {
                    Some(line) => {
                        if !file.append(line.as_bytes()) {
                            counts.write_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    None => counts.drop_one(),
                }
            }
            Item::Flush(answer) => {
                sync_file(counts, file);
                let _ = answer.try_send(());
            }
        }
    }
}

#[cfg(test)]
mod tests;
