//! A request that somebody wrote by hand, in the form that the inspection gets it from this proxy.
//!
//! The try of an edit of the rules (`rules::tryout`) inspects such a request with two generations. It has to see what
//! the proxy shows the inspector, so the request is made by the same steps as `Conn::exchange` takes for a request
//! that came in: the head is written as the bytes of an HTTP/1.1 head (for a stream of HTTP/2 or HTTP/3 as
//! `head::fields` writes it) and checked by `head::parse`; a body whose type the inspection does not read is refused
//! with the 415 of `exchange`; the first `inspect_body` bytes of the body are what is inspected, and a longer body is
//! cut, with the length of the whole in its `Content-Length`; and `represent` makes the fields.
//!
//! What is not the same: a route of the generation that skips the inspection, the `max_body` of a route, a body with
//! a `Content-Encoding` or without a length (the fields that frame the body are made here, from the body that is
//! given, and are not accepted from the writer, see `refused_field`), and the address of the client and of the server
//! (the caller gives them to the kernel).

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use tukuyomi_kernel::{Engine, limits};

use super::represent::{Represented, represent};
use crate::inbound::head::{self, Head, Limits, Reject, Source, fields, is_token};

/// How the request came: over HTTP/1.1, or on a stream of HTTP/2 or HTTP/3. The inspection is told `HTTP/1.1`,
/// `HTTP/2.0` or `HTTP/3.0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wire {
    H1,
    H2,
    H3,
}

/// The request as it is written: no field of it frames the body.
#[derive(Clone, Copy, Debug)]
pub struct Written<'a> {
    pub wire: Wire,
    pub method: &'a str,
    /// The value of `Host`.
    pub host: &'a str,
    /// The target in origin-form: the path, and `?` and the query if there is one.
    pub target: &'a str,
    /// The other fields, in the order they are sent, as name and value.
    pub fields: &'a [(&'a str, &'a str)],
    /// The type of the body, if there is a body. `Content-Type` is made from it.
    pub body_type: Option<&'a str>,
    pub body: &'a [u8],
    /// The engine that inspects the request: Coraza reads an XML body, ModSecurity does not.
    pub engine: Engine,
}

/// The limits of the proxy that the request is held to: `max_head_bytes`, `max_body` and `inspect_body`.
#[derive(Clone, Copy, Debug)]
pub struct Terms {
    pub max_head_bytes: usize,
    pub max_body: usize,
    pub inspect_body: usize,
}

/// What the kernel is given: the request as `exchange` hands it to the ticket.
#[derive(Debug)]
pub struct Probed {
    pub method: Vec<u8>,
    pub target: Vec<u8>,
    pub proto: &'static [u8],
    pub headers: Vec<(Bytes, Bytes)>,
    /// The first `inspect_body` bytes of the body, or all of it.
    pub body: Bytes,
    /// The body is longer than `body`.
    pub cut: bool,
}

/// A field that the writer may not give: the ones that frame the body or code it. `Content-Length` and
/// `Transfer-Encoding` are made from the body, so a value that the writer gave could say something else than the
/// body does. `Content-Encoding` would need a coded body. `Host` is given on its own. `Content-Type` is made from the
/// type of the body, if there is one.
pub fn refused_field(name: &str, has_body: bool) -> bool {
    [
        "content-length",
        "transfer-encoding",
        "content-encoding",
        "host",
    ]
    .iter()
    .any(|refused| name.eq_ignore_ascii_case(refused))
        || (has_body && name.eq_ignore_ascii_case("content-type"))
}

/// How many fields the writer may give. The kernel is shown at most 64 fields, and the `Host` is one of them. A body brings a
/// `Content-Type` and a `Content-Length`, and a `POST`, `PUT` or `PATCH` without a body is shown a `Content-Length: 0`
/// that `represent` makes, as it is for a request that came in.
pub fn fields_most(method: &str, has_body: bool) -> usize {
    let own = if has_body {
        2
    } else {
        usize::from(matches!(method, "POST" | "PUT" | "PATCH"))
    };
    limits::HEADERS - 1 - own
}

/// Whether `value` is a value of a field as the head check takes it: no control byte but HTAB.
fn value_ok(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || !(b <= 0x1f || b == 0x7f))
}

/// Whether the names and the values are such that a line of the head cannot be made of them: a name of token bytes
/// and a value without a control byte. Checked before anything is written, because a CR or an LF in a value would
/// start another field.
fn fields_ok(written: &Written<'_>) -> bool {
    written
        .fields
        .iter()
        .all(|(name, value)| !name.is_empty() && name.bytes().all(is_token) && value_ok(value))
        && written.body_type.is_none_or(value_ok)
        && value_ok(written.host)
        && !written.method.is_empty()
        && written.method.bytes().all(is_token)
        && written.target.bytes().all(|b| b.is_ascii_graphic())
}

/// Makes the request, or says why the proxy would not take it: the `Reject` that its head check gives (its status is
/// the answer of the proxy), or `UnsupportedMedia` for a body of a type that is not inspected.
pub fn probed(written: &Written<'_>, terms: &Terms) -> Result<Probed, Reject> {
    if !fields_ok(written) {
        return Err(Reject::BadRequest);
    }
    let limits = Limits {
        max_head_bytes: terms.max_head_bytes,
        max_body: u64::try_from(terms.max_body).unwrap_or(u64::MAX),
    };
    let head = match written.wire {
        Wire::H1 => h1(written, &limits)?,
        Wire::H2 => stream(written, &limits, Source::Http2)?,
        Wire::H3 => stream(written, &limits, Source::Http3)?,
    };
    // As `exchange`: the type of a body that is inspected has to be one that the inspection reads, and an XML type is
    // read by the Coraza engine only.
    let typed = head.inspectable_type() || (written.engine == Engine::Coraza && head.xml_type());
    if !typed && head.content_length().is_some_and(|n| n > 0) {
        return Err(Reject::UnsupportedMedia);
    }
    let cut = written.body.len() > terms.inspect_body;
    let held = &written.body[..written.body.len().min(terms.inspect_body)];
    let Represented { headers, .. } = represent(&head, (!cut).then_some(held.len()), false)?;
    Ok(Probed {
        method: head.method().to_vec(),
        target: head.target().to_vec(),
        proto: head.proto(),
        headers,
        body: Bytes::copy_from_slice(held),
        cut,
    })
}

/// The head of a request of HTTP/1.1, from the bytes that a client would send, checked by `head::parse`.
fn h1(written: &Written<'_>, limits: &Limits) -> Result<Head, Reject> {
    let mut out = Vec::with_capacity(512);
    for part in [
        written.method.as_bytes(),
        b" ",
        written.target.as_bytes(),
        b" HTTP/1.1\r\nHost: ",
        written.host.as_bytes(),
        b"\r\n",
    ] {
        out.extend_from_slice(part);
    }
    for (name, value) in written.fields {
        for part in [name.as_bytes(), b": ", value.as_bytes(), b"\r\n"] {
            out.extend_from_slice(part);
        }
    }
    if let Some(body_type) = written.body_type {
        for part in [b"Content-Type: ", body_type.as_bytes(), b"\r\n"] {
            out.extend_from_slice(part);
        }
    }
    if !written.body.is_empty() {
        out.extend_from_slice(format!("Content-Length: {}\r\n", written.body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    if out.len() > limits.max_head_bytes {
        return Err(Reject::FieldsTooLarge);
    }
    head::parse(&out, limits)?.ok_or(Reject::BadRequest)
}

/// The head of a stream of HTTP/2 or HTTP/3, from the parts that `hyper` and `h3` would give.
fn stream(written: &Written<'_>, limits: &Limits, source: Source) -> Result<Head, Reject> {
    let uri = Uri::try_from(format!("https://{}{}", written.host, written.target))
        .map_err(|_| Reject::BadRequest)?;
    let method = Method::from_bytes(written.method.as_bytes()).map_err(|_| Reject::BadRequest)?;
    let mut builder = Request::builder().method(method).uri(uri);
    let mut add = |name: &str, value: &str| -> Result<(), Reject> {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| Reject::BadRequest)?;
        let value = HeaderValue::from_str(value).map_err(|_| Reject::BadRequest)?;
        if let Some(map) = builder.headers_mut() {
            map.append(name, value);
        }
        Ok(())
    };
    for (name, value) in written.fields {
        add(name, value)?;
    }
    if let Some(body_type) = written.body_type {
        add("content-type", body_type)?;
    }
    if !written.body.is_empty() {
        add("content-length", &written.body.len().to_string())?;
    }
    let (parts, ()) = builder
        .body(())
        .map_err(|_| Reject::BadRequest)?
        .into_parts();
    fields::build(&parts, written.body.is_empty(), limits, source)
}

#[cfg(test)]
mod tests;
