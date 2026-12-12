//! The request that the field section of a stream of HTTP/3 makes: its fields are checked as RFC 9114 asks (sections
//! 4.1.2, 4.2 and 4.3.1) and become the parts of a request, which the head of the request is built from (see
//! `head::fields`).
//!
//! A request is malformed, and is refused with 400, if
//! - a field name has an upper-case letter, or is not a field name, or a value has a byte that no value has (a CR, an
//!   LF, a NUL);
//! - a pseudo-header field is not one of `:method`, `:scheme`, `:authority`, `:path` and `:protocol` (`:status` is one
//!   of responses), or comes after a field that is not one, or comes twice, or is `:protocol` in a request whose method
//!   is not `CONNECT`;
//! - `:method` or `:scheme` or `:path` is missing, or `:path` is empty, or the method, the scheme, the authority or the
//!   path is not what it is to be;
//! - a `CONNECT` has a `:scheme` or a `:path` and no `:protocol`, or a `:protocol` and no `:scheme` or no `:path`: an
//!   extended CONNECT (RFC 8441 and RFC 9220) is the one that has all of them, and it is a request like any
//!   other in its target, with the protocol in its extensions as the HTTP/2 of hyper gives it;
//! - a field belongs to one connection of HTTP/1.1 and not to a stream (`connection`, `proxy-connection`,
//!   `keep-alive`, `transfer-encoding`, `upgrade`), or `te` has a value that is not `trailers`.
//!
//! The rest of the rules, those that a head of any version has (a `host` that is not the `:authority`, an `@` in the
//! authority, a `CONNECT`, the lengths) are the ones of `head::fields`, which sees the parts.

use http::header::{CONNECTION, HeaderName, HeaderValue, TE, TRANSFER_ENCODING, UPGRADE};
use http::request::Parts;
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{Method, Request, Uri};
use hyper::ext::Protocol;

/// The request is malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

/// The fields that belong to one connection of HTTP/1.1 (RFC 9110, section 7.6.1) and so may not be in a request of a
/// stream (the field `connection` itself and `te` are looked at apart).
const OF_THE_CONNECTION: [&str; 3] = ["proxy-connection", "keep-alive", "upgrade"];

/// A field of a section: its name and its value if they are what a field of HTTP/3 has.
pub fn header(name: &[u8], value: &[u8]) -> Result<(HeaderName, HeaderValue), Malformed> {
    if name.iter().any(u8::is_ascii_uppercase) {
        return Err(Malformed);
    }
    let name = HeaderName::from_bytes(name).map_err(|_| Malformed)?;
    let value = HeaderValue::from_bytes(value).map_err(|_| Malformed)?;
    Ok((name, value))
}

/// The pseudo-header fields and the fields of a request, as they come.
#[derive(Default)]
pub struct Builder {
    /// A field that is not a pseudo-header field has come.
    plain: bool,
    method: Option<Method>,
    scheme: Option<Scheme>,
    authority: Option<Authority>,
    path: Option<PathAndQuery>,
    protocol: Option<Protocol>,
    fields: Vec<(HeaderName, HeaderValue)>,
}

impl Builder {
    pub fn new() -> Builder {
        Builder::default()
    }

    /// The next line of the section.
    pub fn field(&mut self, name: &[u8], value: &[u8]) -> Result<(), Malformed> {
        if let Some(pseudo) = name.strip_prefix(b":") {
            // A pseudo-header field is before every other, and none comes twice.
            if self.plain {
                return Err(Malformed);
            }
            match pseudo {
                b"method" if self.method.is_none() => {
                    self.method = Some(Method::from_bytes(value).map_err(|_| Malformed)?);
                }
                b"scheme" if self.scheme.is_none() => {
                    self.scheme = Some(Scheme::try_from(value).map_err(|_| Malformed)?);
                }
                b"authority" if self.authority.is_none() => {
                    self.authority = Some(Authority::try_from(value).map_err(|_| Malformed)?);
                }
                b"path" if self.path.is_none() => {
                    self.path = Some(PathAndQuery::try_from(value).map_err(|_| Malformed)?);
                }
                b"protocol" if self.protocol.is_none() => {
                    let value = std::str::from_utf8(value).map_err(|_| Malformed)?;
                    self.protocol = Some(Protocol::from(value));
                }
                _ => return Err(Malformed),
            }
            return Ok(());
        }
        self.plain = true;
        let (name, value) = header(name, value)?;
        if name == CONNECTION
            || name == TRANSFER_ENCODING
            || name == UPGRADE
            || OF_THE_CONNECTION.contains(&name.as_str())
            || (name == TE && value.as_bytes() != b"trailers")
        {
            return Err(Malformed);
        }
        self.fields.push((name, value));
        Ok(())
    }

    /// The parts of the request, if the section had what a request has.
    pub fn finish(self) -> Result<Parts, Malformed> {
        let method = self.method.ok_or(Malformed)?;
        // Only a CONNECT has a protocol, and a CONNECT that has one is a request that has a target like any other.
        if self.protocol.is_some() && method != Method::CONNECT {
            return Err(Malformed);
        }
        let uri = if method == Method::CONNECT && self.protocol.is_none() {
            // A CONNECT has the authority and no scheme and no path (section 4.4); `head::fields` refuses it.
            if self.scheme.is_some() || self.path.is_some() {
                return Err(Malformed);
            }
            Uri::from_parts(uri_parts(None, self.authority, None)).map_err(|_| Malformed)?
        } else {
            // The scheme and the path are there, and the path is not empty (section 4.3.1).
            let scheme = self.scheme.ok_or(Malformed)?;
            let path = self.path.ok_or(Malformed)?;
            if path.as_str().is_empty() {
                return Err(Malformed);
            }
            // Without an authority the name is the one of the `host` field: the target is in origin-form.
            let scheme = self.authority.is_some().then_some(scheme);
            Uri::from_parts(uri_parts(scheme, self.authority, Some(path))).map_err(|_| Malformed)?
        };
        let mut request = Request::new(());
        *request.method_mut() = method;
        *request.uri_mut() = uri;
        if let Some(protocol) = self.protocol {
            request.extensions_mut().insert(protocol);
        }
        for (name, value) in self.fields {
            request.headers_mut().append(name, value);
        }
        Ok(request.into_parts().0)
    }
}

/// The parts of a `Uri`.
fn uri_parts(
    scheme: Option<Scheme>,
    authority: Option<Authority>,
    path: Option<PathAndQuery>,
) -> http::uri::Parts {
    let mut parts = http::uri::Parts::default();
    parts.scheme = scheme;
    parts.authority = authority;
    parts.path_and_query = path;
    parts
}

#[cfg(test)]
mod tests;
