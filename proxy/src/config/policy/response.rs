//! The `block_response` and `upstream_error_response` objects, at the top of the configuration and in a host policy
//! (see `policy`): the body that the response gets when a rule blocked the request (`block_response`), and when the
//! exchange with the upstream failed in a way that is the upstream's (`upstream_error_response`, see
//! `inbound::conn`). Each is `{"content_type", "body"}`, both present.
//!
//! `content_type` is exactly `text/html`, `text/plain` or `application/json`. `body` is 1 to 4096 bytes of UTF-8, as
//! the JSON of the file spells it once its escapes are read, and is sent as it is: nothing is trimmed or encoded
//! again. It may hold `::REQUEST_ID::`, 14 bytes of ASCII, at most once, which the response replaces with the number
//! of the request (at most 33 bytes, see `inbound::session`); with the longest number the body is at most 4096
//! bytes, so a body with the sequence is at most 4077 bytes. No other `::name::` means anything. The body of
//! `application/json` has to be one JSON value (a number has to fit a 64-bit float, as the reader of JSON that the
//! configuration is read with takes it), with no repeated key in any of its objects and no key that holds the
//! sequence, once the escapes are read: the sequence that is written in the text is then in a string that is a
//! value, for nothing else of JSON can hold it, and an escape that reads as the sequence is not one. A body of another
//! type is not looked at.
//!
//! The object of a host policy is `{}`, which turns the body off for the hosts of the policy, or has both keys, which
//! replace the body of the configuration; a key that the policy leaves out takes the one of the configuration. The
//! object of the configuration has both keys. The checks are made in this order: the type, the length of the body,
//! the number of the sequences, the length with the longest number, and last the JSON.

use std::collections::BTreeSet;
use std::fmt;

use bytes::Bytes;
use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, SeqAccess, Visitor};

use crate::config::{ConfigError, Object, ensure, present};

/// The sequence that the number of the request takes the place of, the longest number of a request in bytes (16
/// hexadecimal digits, `-` and 16 more, see `inbound::session`), and the longest body of the response in bytes, with
/// the number of the request in it. The response (`inbound::answer`) holds to the same.
pub const ID_PLACE: &str = "::REQUEST_ID::";
pub const MAX_ID: usize = 33;
pub const MAX_BODY: usize = 4096;

/// The type of the response, one of the three that are allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentType {
    Html,
    Plain,
    Json,
}

impl ContentType {
    /// The value of the `Content-Type` field.
    pub fn field(self) -> &'static str {
        match self {
            ContentType::Html => "text/html; charset=utf-8",
            ContentType::Plain => "text/plain; charset=utf-8",
            ContentType::Json => "application/json",
        }
    }
}

/// A body, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseConfig {
    pub content_type: ContentType,
    /// The text as it is sent, with the sequence that the number takes the place of in it, if there is one.
    pub body: Bytes,
    /// Where that sequence is in `body`.
    pub id_at: Option<usize>,
}

/// The body of a host policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostResponse {
    /// Left out: the body of the configuration, if it has one.
    Inherited,
    /// `{}`: no body.
    Off,
    /// Its own.
    Own(ResponseConfig),
}

/// The object of the configuration as it is written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawResponse {
    content_type: String,
    body: String,
}

/// The object of a host policy as it is written: every key may be left out, for `{}` is one of its forms.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawHostResponse {
    #[serde(default, deserialize_with = "present")]
    content_type: Option<String>,
    #[serde(default, deserialize_with = "present")]
    body: Option<String>,
}

/// The sentences of the refusals about one of the two objects.
pub(super) struct Sentences {
    neither: &'static str,
    content_type: &'static str,
    size: &'static str,
    twice: &'static str,
    longest: &'static str,
    json: &'static str,
}

pub(super) const BLOCK: Sentences = Sentences {
    neither: "a host policy block_response is neither empty nor content_type and body",
    content_type: "block_response content_type is not text/html, text/plain or application/json",
    size: "block_response body is empty or over 4096 bytes",
    twice: "block_response body has more than one ::REQUEST_ID::",
    longest: "block_response body with the longest request id is over 4096 bytes",
    json: "block_response body is not valid JSON with unique keys and ::REQUEST_ID:: only in string values",
};

pub(super) const UPSTREAM: Sentences = Sentences {
    neither: "a host policy upstream_error_response is neither empty nor content_type and body",
    content_type: "upstream_error_response content_type is not text/html, text/plain or application/json",
    size: "upstream_error_response body is empty or over 4096 bytes",
    twice: "upstream_error_response body has more than one ::REQUEST_ID::",
    longest: "upstream_error_response body with the longest request id is over 4096 bytes",
    json: "upstream_error_response body is not valid JSON with unique keys and ::REQUEST_ID:: only in string values",
};

/// The object of the configuration, checked. A refusal comes with the key that it is about.
pub(super) fn whole(
    raw: RawResponse,
    says: &Sentences,
) -> Result<ResponseConfig, (ConfigError, &'static str)> {
    let content_type = match raw.content_type.as_str() {
        "text/html" => ContentType::Html,
        "text/plain" => ContentType::Plain,
        "application/json" => ContentType::Json,
        _ => return Err((ConfigError(says.content_type), "content_type")),
    };
    let body = raw.body;
    ensure((1..=MAX_BODY).contains(&body.len()), says.size).map_err(|e| (e, "body"))?;
    let first = body.find(ID_PLACE);
    ensure(first == body.rfind(ID_PLACE), says.twice).map_err(|e| (e, "body"))?;
    if first.is_some() {
        let longest = body.len().saturating_sub(ID_PLACE.len()) + MAX_ID;
        ensure(longest <= MAX_BODY, says.longest).map_err(|e| (e, "body"))?;
    }
    if content_type == ContentType::Json && !json_ok(&body) {
        return Err((ConfigError(says.json), "body"));
    }
    Ok(ResponseConfig {
        content_type,
        body: Bytes::from(body.into_bytes()),
        id_at: first,
    })
}

/// The object of a host policy, checked. A refusal comes with the key that it is about, none for the object as a
/// whole.
pub(super) fn host(
    raw: Option<Object<RawHostResponse>>,
    says: &Sentences,
) -> Result<HostResponse, (ConfigError, Option<&'static str>)> {
    match raw {
        None => Ok(HostResponse::Inherited),
        Some(Object(RawHostResponse {
            content_type: None,
            body: None,
        })) => Ok(HostResponse::Off),
        Some(Object(RawHostResponse {
            content_type: Some(content_type),
            body: Some(body),
        })) => whole(RawResponse { content_type, body }, says)
            .map(HostResponse::Own)
            .map_err(|(e, key)| (e, Some(key))),
        Some(_) => Err((ConfigError(says.neither), None)),
    }
}

/// Whether `body` is one JSON value in which no object has a key twice and no key holds the sequence. The sequence that
/// is written in the text of a JSON value is in a string, and in a string that is a value if it is in no key.
fn json_ok(body: &str) -> bool {
    serde_json::from_str::<Unique>(body).is_ok()
}

/// A JSON value that is read only to find a key that an object has twice, and a key that holds the sequence.
struct Unique;

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Unique, D::Error> {
        deserializer.deserialize_any(UniqueVisitor)
    }
}

struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = Unique;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_str<E>(self, _: &str) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_unit<E>(self) -> Result<Unique, E> {
        Ok(Unique)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
        while seq.next_element::<Unique>()?.is_some() {}
        Ok(Unique)
    }

    /// The keys of one object are kept until its end, and no longer.
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if key.contains(ID_PLACE) || !seen.insert(key) {
                return Err(serde::de::Error::custom(
                    "a key is repeated or holds the id",
                ));
            }
            map.next_value::<Unique>()?;
        }
        Ok(Unique)
    }
}

#[cfg(test)]
mod tests;
