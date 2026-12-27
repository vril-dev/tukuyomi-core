//! The `capture` object of the main file: where the proxy keeps a copy of the requests that a rule blocked, or that a
//! rule matched while the rules only detect, what it copies of them, and how many of them it holds until they are
//! written (see `log::capture`).
//!
//! The object may be left out, and then nothing is copied. When it is there it has the keys `dir` (an absolute clean
//! path of at most 3840 bytes; the directory is looked at when the proxy starts, and is none of the other working
//! directories of the file, see `places`), `file_bytes` (from 1 MiB, or the longest line that `body_bytes` allows if
//! that is more, to 1 GiB: a line that would take the file in use above it starts the next file, and a line longer
//! than it would be the only one in its file), `files` (2 to 64: the files kept, the one in use included),
//! `queue_bytes` (from the largest copy that one request can make, to 4 GiB: the bytes that the copies that wait to
//! be written may hold together) and `body_bytes` (0 to 1 MiB: the first bytes of the inspected body that are kept; 0
//! keeps none), and it may have these:
//! - `sync_ms` (1 to 60000): as for `records`.
//! - `requests`: `off` (the default) or `judged`. It is what a route that has no `capture` of its own does.
//! - `redact_headers`: at most 64 names of fields, ASCII case ignored, whose values are not kept (the line shows
//!   `[REDACTED]` for them). Left out, it is `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie` and
//!   `X-API-Key`. A list that is there takes the place of those names, an empty one included.
//! - `redact_body_types`: at most 16 media types (`type/subtype`, ASCII case ignored) whose bodies are not kept.
//!   Left out, it is `multipart/form-data`. A list that is there takes the place of that type.
//!
//! A route may have `capture` of its own, `off` or `judged` (see `forward`); a route with `judged` needs this object.

use std::path::PathBuf;

use serde::Deserialize;
use tukuyomi_kernel::limits::{BODY, HEADER_NAME, HEADER_TOTAL, HEADERS, METHOD, URI};

use crate::config::records::{MAX_SYNC_MS, number};
use crate::config::{
    ConfigError, ForwardSettings, GIB, MAX_RECORD_FILES, MIB, Object, bytes, ensure, path, present,
    within,
};
use crate::inbound::head::is_token;

/// The most names in `redact_headers`.
const MAX_REDACT_HEADERS: usize = 64;
/// The most media types in `redact_body_types`.
const MAX_REDACT_TYPES: usize = 16;
/// The longest part of a media type, as RFC 6838 gives it.
const MAX_TYPE_PART: usize = 127;
/// The most bytes `queue_bytes` can be.
const MAX_QUEUE_BYTES: u64 = 4 * GIB;
/// The fields whose values are not kept when `redact_headers` is left out.
const REDACT_HEADERS: [&str; 5] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
];
/// The bodies that are not kept when `redact_body_types` is left out.
const REDACT_BODY_TYPES: [&str; 1] = ["multipart/form-data"];
/// What a field that is not kept shows in place of its value, in the line of a copy (see `log::capture`).
pub const REDACTED: &str = "[REDACTED]";
/// The bytes of a line of a copy besides the method, the target, the fields and the body, in the worst case: the keys,
/// the time, the numbers of the connection and of the rules, the address of the client and the flags.
pub const FIXED_MAX: usize = 1024;
/// The bytes that a field takes in `headers` of the line besides its name and its value: `["`, `","`, `"]` and the
/// comma.
const PAIR: usize = 8;

/// The longest line that a copy of a request can make when `body_bytes` bytes of the body are kept, in bytes with its
/// line feed. Each byte of the method, the target and the fields takes at most three bytes (`%XX`), the fields are at
/// most `HEADERS` and have at most `HEADER_TOTAL` bytes of names and values together, a field that is not kept shows
/// `REDACTED`, and the body takes four bytes for each three. The files of the capture are to hold such a line whole.
pub fn longest_line(body_bytes: usize) -> usize {
    let text = 3 * (METHOD + URI + HEADER_TOTAL);
    FIXED_MAX + text + HEADERS * (PAIR + REDACTED.len()) + 4 * body_bytes.div_ceil(3) + 1
}

/// The `capture` object, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capture {
    pub dir: PathBuf,
    /// The size above which the file in use is not given another line.
    pub file_bytes: u64,
    /// The files kept, the one in use included.
    pub files: usize,
    /// The most bytes that the copies that wait to be written hold together.
    pub queue_bytes: usize,
    /// The most bytes of the inspected body that a copy keeps.
    pub body_bytes: usize,
    /// How often at least the lines written to the file are made to reach the disk; none: the operating system
    /// decides.
    pub sync_ms: Option<u32>,
    /// What a route without a value of its own does.
    pub requests: CaptureMode,
    /// The names of the fields whose values are not kept, in lower case.
    pub redact_headers: Vec<String>,
    /// The media types whose bodies are not kept, in lower case.
    pub redact_body_types: Vec<String>,
}

/// Which requests are copied: `capture.requests`, and `capture` of a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureMode {
    /// None.
    Off,
    /// The requests that a rule blocked, and those that a rule matched while the rules only detect.
    Judged,
}

impl CaptureMode {
    /// What a request of a route does that has `route` as its `capture`, when the file's `requests` is `self`.
    pub fn for_route(self, route: Option<CaptureMode>) -> CaptureMode {
        route.unwrap_or(self)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::config) struct RawCapture {
    dir: String,
    file_bytes: u64,
    files: usize,
    queue_bytes: u64,
    body_bytes: u64,
    #[serde(default, deserialize_with = "present")]
    sync_ms: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    requests: Option<String>,
    #[serde(default, deserialize_with = "present")]
    redact_headers: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    redact_body_types: Option<Vec<String>>,
}

/// `text` as the mode of a file or of a route.
fn mode(text: &str, bad: &'static str) -> Result<CaptureMode, ConfigError> {
    match text {
        "off" => Ok(CaptureMode::Off),
        "judged" => Ok(CaptureMode::Judged),
        _ => Err(ConfigError(bad)),
    }
}

/// The `capture` of a route.
pub(in crate::config) fn route_mode(text: &str) -> Result<CaptureMode, ConfigError> {
    mode(text, "a route capture is not off or judged")
}

/// The names of `redact_headers` in lower case: at most `MAX_REDACT_HEADERS`, each of 1 to 256 characters of a token.
fn header_names(list: Vec<String>) -> Result<Vec<String>, ConfigError> {
    ensure(
        list.len() <= MAX_REDACT_HEADERS
            && list
                .iter()
                .all(|name| (1..=HEADER_NAME).contains(&name.len()) && name.bytes().all(is_token)),
        "capture redact_headers is not a list of at most 64 field names",
    )?;
    Ok(list
        .into_iter()
        .map(|name| name.to_ascii_lowercase())
        .collect())
}

/// One part of a media type: 1 to 127 characters of a token.
fn type_part(part: &str) -> bool {
    (1..=MAX_TYPE_PART).contains(&part.len()) && part.bytes().all(is_token)
}

/// The types of `redact_body_types` in lower case: at most `MAX_REDACT_TYPES`, each `type/subtype` and nothing else
/// (no parameter).
fn media_types(list: Vec<String>) -> Result<Vec<String>, ConfigError> {
    ensure(
        list.len() <= MAX_REDACT_TYPES
            && list.iter().all(|text| {
                text.split_once('/')
                    .is_some_and(|(a, b)| type_part(a) && type_part(b))
            }),
        "capture redact_body_types is not a list of at most 16 media types",
    )?;
    Ok(list
        .into_iter()
        .map(|text| text.to_ascii_lowercase())
        .collect())
}

/// Checks the object. The checks are in the order of the sentences.
pub(in crate::config) fn check(
    raw: Option<Object<RawCapture>>,
) -> Result<Option<Capture>, ConfigError> {
    let Some(Object(raw)) = raw else {
        return Ok(None);
    };
    let dir = path(
        raw.dir,
        "capture dir is not an absolute clean path of at most 3840 bytes",
    )?;
    ensure(
        raw.body_bytes <= BODY,
        "capture body_bytes is not 0 to 1 MiB",
    )?;
    let body_bytes = usize::try_from(raw.body_bytes)
        .map_err(|_| ConfigError("capture body_bytes is not 0 to 1 MiB"))?;
    // A line longer than the file is the only one in it: the file holds the longest line that a copy can make.
    let longest = u64::try_from(longest_line(body_bytes)).unwrap_or(u64::MAX);
    ensure(
        (MIB.max(longest)..=GIB).contains(&raw.file_bytes),
        "capture file_bytes is below 1 MiB or the longest line, or above 1 GiB",
    )?;
    ensure(
        within(raw.files, 2, bytes(MAX_RECORD_FILES)),
        "capture files is not 2 to 64",
    )?;
    // The largest copy: the body, the fields of the head (`HEADER_TOTAL` bytes of names and values), the target and the
    // method.
    let largest = body_bytes + HEADER_TOTAL + URI + METHOD;
    let queue_bytes = usize::try_from(raw.queue_bytes)
        .ok()
        .filter(|&n| within(n, bytes(largest), MAX_QUEUE_BYTES))
        .ok_or(ConfigError(
            "capture queue_bytes is below the largest copy or above 4 GiB",
        ))?;
    let sync_ms = raw
        .sync_ms
        .map(|ms| number(ms, 1, MAX_SYNC_MS, "capture sync_ms is not 1 to 60000"))
        .transpose()?;
    let requests = raw
        .requests
        .as_deref()
        .map(|text| mode(text, "capture requests is not off or judged"))
        .transpose()?
        .unwrap_or(CaptureMode::Off);
    let redact_headers = match raw.redact_headers {
        Some(list) => header_names(list)?,
        None => REDACT_HEADERS
            .iter()
            .map(|name| (*name).to_string())
            .collect(),
    };
    let redact_body_types = match raw.redact_body_types {
        Some(list) => media_types(list)?,
        None => REDACT_BODY_TYPES
            .iter()
            .map(|name| (*name).to_string())
            .collect(),
    };
    Ok(Some(Capture {
        dir,
        file_bytes: raw.file_bytes,
        files: raw.files,
        queue_bytes,
        body_bytes,
        sync_ms,
        requests,
        redact_headers,
        redact_body_types,
    }))
}

/// The `capture` object against the routes: a route that has `judged` needs the object.
pub(crate) fn consistent(
    capture: Option<&Capture>,
    forward: &ForwardSettings,
) -> Result<(), ConfigError> {
    ensure(
        capture.is_some()
            || !forward
                .routes
                .targets()
                .any(|route| route.capture == Some(CaptureMode::Judged)),
        "a route has capture judged while the file has no capture object",
    )
}
