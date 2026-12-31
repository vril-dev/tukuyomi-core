#![forbid(unsafe_code)]
mod config;
mod engine;
mod process;
mod protocol;
mod requests;
pub use config::{Config, ConfigError};
pub use engine::Engine;
pub use protocol::codec::Matched;
pub use requests::supervisor::{
    Failure, Phase, Reason, Refused, ReqId, Request, Response, Shutdown, Status, Supervisor,
    Verdict,
};

/// The upper limits that `submit` enforces, for a host that checks its input before submitting.
pub mod limits {
    pub const BODY: u64 = crate::protocol::codec::MAX_DECLARED; // body bytes inspected
    pub const ADDR: usize = crate::protocol::codec::MAX_ADDR; // client and server address bytes, each
    pub const METHOD: usize = crate::protocol::codec::MAX_METHOD;
    pub const URI: usize = crate::protocol::codec::MAX_URI;
    pub const HEADERS: usize = crate::protocol::codec::MAX_HEADERS; // header count
    pub const HEADER_NAME: usize = crate::protocol::codec::MAX_HDR_NAME;
    pub const HEADER_VALUE: usize = crate::protocol::codec::MAX_HDR_VALUE;
    pub const HEADER_TOTAL: usize = crate::protocol::codec::MAX_HDR_TOTAL; // sum of the name and value lengths of all headers
    pub const RESPONSE_BODY: usize = crate::protocol::codec::MAX_RESP_BODY; // response body bytes inspected
    /// The media types of a response body that the inspector reads (`submit_response` refuses a body of another type).
    /// The Go inspector pins the same list (`SecResponseBodyMimeType` of its fixed directives).
    pub const RESPONSE_TYPES: [&str; 6] = [
        "text/html",
        "text/plain",
        "text/xml",
        "application/json",
        "application/xml",
        "application/xhtml+xml",
    ];

    /// Whether the inspector reads a response body of this media type (the part of the `Content-Type` field before
    /// the first `;`, without the blanks around it): a type of `RESPONSE_TYPES`, or any type whose name ends in
    /// `+json` or `+xml` (the suffixes of RFC 6839), such as `application/problem+json`. The names are the
    /// characters that RFC 6838 allows, at most 127 bytes each, and the part before the suffix is not empty.
    pub fn response_type(essence: &[u8]) -> bool {
        if RESPONSE_TYPES
            .iter()
            .any(|known| essence.eq_ignore_ascii_case(known.as_bytes()))
        {
            return true;
        }
        let name = |part: &[u8]| {
            !part.is_empty()
                && part.len() <= 127
                && part
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
        };
        let Some(slash) = essence.iter().position(|&b| b == b'/') else {
            return false;
        };
        let (kind, subtype) = (&essence[..slash], &essence[slash + 1..]);
        let suffixed = [b"+json".as_slice(), b"+xml".as_slice()]
            .iter()
            .any(|suffix| {
                subtype.len() > suffix.len()
                    && subtype[subtype.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
            });
        suffixed && name(kind) && name(subtype)
    }
}
