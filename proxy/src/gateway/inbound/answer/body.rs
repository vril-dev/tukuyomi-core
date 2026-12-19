//! The response that has the body that the configuration gives (see `config::policy`): to a request that a rule
//! blocked, and to one that failed at the upstream, as the policy for its `Host` says (see `policy`). It has the status
//! of the reply, the type and the length of the body, and the fields that keep the body from being taken for anything
//! but what it is: never sniffed, never stored, and, for HTML, a policy that lets it load nothing and submit nothing.
//! The number of the request takes the place of `::REQUEST_ID::` in the body, once, as the response is made (never one
//! that the client sent). The response to a `HEAD` has the same fields, with the length that the body has, and no body,
//! which is not made.

use bytes::Bytes;
use http::header::{
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE, PRAGMA,
    X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderValue, Response, StatusCode};

use super::Out;
use crate::config::{ContentType, ID_PLACE, MAX_ID, ResponseConfig};

/// The `Content-Security-Policy` of an HTML body: it may have a style of its own and an image that is data, and it
/// loads nothing, submits nothing and is shown in no frame.
const HTML_POLICY: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// The response with the body of `config` and the number `id` of the request, with `status`; none if the number is
/// longer than the configuration allows for (it has held the body to its longest size for the longest number, so a
/// number that is not longer fits), and then the answer is the empty one. `head_only`: the response to a `HEAD`.
pub(in crate::gateway::inbound) fn with_body(
    config: &ResponseConfig,
    status: u16,
    id: &str,
    head_only: bool,
) -> Option<Response<Out>> {
    let length = match config.id_at {
        Some(_) if id.len() > MAX_ID => return None,
        Some(_) => config
            .body
            .len()
            .checked_sub(ID_PLACE.len())?
            .checked_add(id.len())?,
        None => config.body.len(),
    };
    let body = if head_only {
        Out::Empty
    } else {
        Out::Bytes(Some(render(config, id, length)?))
    };
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::from_u16(status).ok()?;
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(config.content_type.field()),
    );
    headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    if config.content_type == ContentType::Html {
        headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(HTML_POLICY),
        );
    }
    Some(response)
}

/// The body of `length` bytes with `id` where it is to be; the bytes of the configuration themselves if it has no
/// place for one.
fn render(config: &ResponseConfig, id: &str, length: usize) -> Option<Bytes> {
    let Some(at) = config.id_at else {
        return Some(config.body.clone());
    };
    let before = config.body.get(..at)?;
    let after = config.body.get(at.checked_add(ID_PLACE.len())?..)?;
    let mut body = Vec::with_capacity(length);
    body.extend_from_slice(before);
    body.extend_from_slice(id.as_bytes());
    body.extend_from_slice(after);
    Some(Bytes::from(body))
}

#[cfg(test)]
mod tests;
