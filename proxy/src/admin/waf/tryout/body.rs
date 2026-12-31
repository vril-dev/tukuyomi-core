//! The body of `POST /api/try`, read and checked before the store is looked at (see the module above for what it
//! holds and the limits).

use std::net::IpAddr;

use serde::Deserialize;
use serde_json::Value;
use tukuyomi_kernel::{Engine, limits};

use crate::admin::waf::import::{Put, decode};
use crate::inbound::conn::probe::{Wire, fields_most};
use crate::rules::bundle::{Fingerprint, MAX_FILES, Mode};
use crate::rules::collect::CollectError;
use crate::rules::derive::{self, Change, Edit};
use crate::rules::tryout::samples;

/// Why the fields of the request that was written are too many for the head (see `Pasted::checked`).
const TOO_MANY_FIELDS: &str = "request.headers has more fields than the head holds (at most 63, 62 for POST, PUT and PATCH, and 61 with a body)";

/// The most bytes of the body of the request that was written: what the kernel takes.
const BODY_MAX: usize = limits::BODY as usize;
/// The most bytes of a value in the base64 of such a body.
const BODY_ENCODED_MAX: usize = BODY_MAX.div_ceil(3) * 4;
/// The name of the argument and of the cookie of the samples when the probe names none.
const ARG: &str = "q";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    name: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Typed {
    #[serde(rename = "type")]
    kind: String,
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pasted {
    #[serde(default, deserialize_with = "crate::config::present")]
    query: Option<String>,
    #[serde(default)]
    headers: Vec<Field>,
    #[serde(default, deserialize_with = "crate::config::present")]
    body: Option<Typed>,
    #[serde(default, deserialize_with = "crate::config::present")]
    client: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    host: String,
    method: String,
    path: String,
    #[serde(default, deserialize_with = "crate::config::present")]
    arg: Option<String>,
    #[serde(default, deserialize_with = "crate::config::present")]
    protocol: Option<String>,
    #[serde(default, deserialize_with = "crate::config::present")]
    request: Option<Pasted>,
}

/// The body of the request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    base: String,
    #[serde(default)]
    put: Vec<Put>,
    #[serde(default)]
    remove: Vec<String>,
    #[serde(default, deserialize_with = "crate::config::present")]
    load: Option<Vec<String>>,
    #[serde(default, deserialize_with = "crate::config::present")]
    routes: Option<Value>,
    #[serde(default, deserialize_with = "crate::config::present")]
    engine: Option<String>,
    #[serde(default, deserialize_with = "crate::config::present")]
    detect_only: Option<bool>,
    probe: Probe,
}

/// The request that was written, checked.
pub(super) struct Request {
    pub(super) wire: Wire,
    pub(super) host: String,
    pub(super) method: String,
    pub(super) target: String,
    pub(super) fields: Vec<(String, String)>,
    pub(super) body: Option<(String, Vec<u8>)>,
    pub(super) client: Option<String>,
}

/// What is tried: where the edit is for, and the request that was written, if there is one.
pub(super) struct Asked {
    pub(super) wire: Wire,
    pub(super) host: String,
    pub(super) method: String,
    pub(super) path: String,
    pub(super) arg: String,
    pub(super) request: Option<Request>,
}

/// What the body asks for, checked.
pub struct Tryout {
    pub(super) edit: derive::Request,
    pub(super) asked: Asked,
}

fn refuse(reason: &'static str) -> CollectError {
    CollectError {
        reason,
        subject: None,
    }
}

fn refuse_at(reason: &'static str, subject: &str) -> CollectError {
    CollectError {
        reason,
        subject: Some(subject.into()),
    }
}

/// A `Host` as the exclusion of the screen names it: letters, digits, `-` and `.`, and a port, if there is one, of 1 to
/// 65535 without a leading zero; 1 to 253 bytes.
fn host_ok(host: &str) -> bool {
    let (name, port) = match host.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    host.len() <= 253
        && port.is_none_or(|port| {
            !port.starts_with('0')
                && port.parse::<u16>().is_ok_and(|n| n > 0)
                && port.bytes().all(|b| b.is_ascii_digit())
        })
        && !name.is_empty()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// A method as the exclusion of the screen names it: 1 to 32 capital letters, and not `CONNECT`.
fn method_ok(method: &str) -> bool {
    (1..=32).contains(&method.len())
        && method.bytes().all(|b| b.is_ascii_uppercase())
        && method != "CONNECT"
}

/// The name of an argument as the exclusion of the screen names it: letters, digits, `_` and `-`, starting with a letter
/// or `_`, and `.` between names; 1 to 128 bytes.
fn arg_ok(name: &str) -> bool {
    name.len() <= 128
        && name.split('.').enumerate().all(|(at, part)| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                && (at > 0
                    || part
                        .bytes()
                        .next()
                        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_'))
        })
}

/// A path or a query: visible ASCII only, and the rest of the form is the head check's.
fn graphic(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_graphic())
}

impl Body {
    /// The request that the body makes, or why it is refused. Everything that needs no store is checked here, the counts
    /// first, before anything is decoded. `terms` are the limits of the proxy.
    pub fn request(self) -> Result<Tryout, CollectError> {
        let changes = [
            self.put.len(),
            self.remove.len(),
            self.load.as_ref().map_or(0, Vec::len),
        ];
        if changes.iter().any(|&count| count > MAX_FILES) {
            return Err(refuse(derive::TOO_MANY_CHANGES));
        }
        let base = Fingerprint::from_hex(self.base.as_bytes())
            .ok_or_else(|| refuse("base is not 64 lowercase hexadecimal digits"))?;
        let engine = self
            .engine
            .as_deref()
            .map(|name| {
                Engine::parse(name).ok_or_else(|| {
                    refuse("engine is not the name of an engine (coraza or modsecurity)")
                })
            })
            .transpose()?;
        let mode = self
            .detect_only
            .map(|detect| if detect { Mode::Detect } else { Mode::Block });
        let routes = self
            .routes
            .map(|routes| serde_json::to_vec(&routes))
            .transpose()
            .map_err(|_| refuse("the routes cannot be read"))?;
        let put = self
            .put
            .into_iter()
            .map(|part| {
                let data = decode(&part.path, &part.data)?;
                Ok((part.path, data))
            })
            .collect::<Result<Vec<_>, CollectError>>()?;
        let edit = derive::Request {
            base,
            engine,
            change: Change::Edit(Edit::new(put, self.remove, self.load, routes, mode)?),
        };
        let Probe {
            host,
            method,
            path,
            arg,
            protocol,
            request,
        } = self.probe;
        if !host_ok(&host) {
            return Err(refuse("probe.host is not a host name"));
        }
        if !method_ok(&method) {
            return Err(refuse(
                "probe.method is not a method (1 to 32 capital letters, not CONNECT)",
            ));
        }
        if !path.starts_with('/') || !graphic(&path) || path.contains(['?', '#']) {
            return Err(refuse(
                "probe.path is not a path (it starts with / and has no ? or #)",
            ));
        }
        // The sample attacks are put in the query of the path, and the target has to fit what the kernel takes.
        if path.len() > samples::PATH_MOST {
            return Err(refuse(
                "probe.path is over 3908 bytes (the sample attacks are added to it)",
            ));
        }
        let arg = arg.unwrap_or_else(|| ARG.to_owned());
        if !arg_ok(&arg) {
            return Err(refuse("probe.arg is not the name of an argument"));
        }
        let wire = match protocol.as_deref() {
            None | Some("h1") => Wire::H1,
            Some("h2") => Wire::H2,
            Some("h3") => Wire::H3,
            Some(_) => return Err(refuse("probe.protocol is not h1, h2 or h3")),
        };
        let request = request
            .map(|pasted| pasted.checked(wire, &host, &method, &path))
            .transpose()?;
        Ok(Tryout {
            edit,
            asked: Asked {
                wire,
                host,
                method,
                path,
                arg,
                request,
            },
        })
    }
}

impl Pasted {
    fn checked(
        self,
        wire: Wire,
        host: &str,
        method: &str,
        path: &str,
    ) -> Result<Request, CollectError> {
        let has_body = self.body.is_some();
        // The head holds 64 fields in all (see `fields_most`). The count is cut before the fields are looked at, so that a
        // long list costs no work.
        if self.headers.len() > limits::HEADERS {
            return Err(refuse(TOO_MANY_FIELDS));
        }
        let mut fields = Vec::with_capacity(self.headers.len());
        for Field { name, value } in self.headers {
            if name.is_empty()
                || name.len() > limits::HEADER_NAME
                || !name.bytes().all(crate::inbound::head::is_token)
            {
                return Err(refuse_at(
                    "a header name is not a token of at most 256 bytes",
                    &name,
                ));
            }
            if value.len() > limits::HEADER_VALUE
                || value
                    .bytes()
                    .any(|b| b != b'\t' && (b <= 0x1f || b == 0x7f))
            {
                return Err(refuse_at(
                    "a header value has a control byte or is over 4096 bytes",
                    &name,
                ));
            }
            if name.eq_ignore_ascii_case("host") {
                if value != host {
                    return Err(refuse("a Host header is not the host of the probe"));
                }
                continue;
            }
            if crate::inbound::conn::probe::refused_field(&name, has_body) {
                return Err(refuse_at(
                    "the framing of the body is made from the body: the header is not accepted",
                    &name,
                ));
            }
            fields.push((name, value));
        }
        if fields.len() > fields_most(method, has_body) {
            return Err(refuse(TOO_MANY_FIELDS));
        }
        let target = match self.query {
            Some(query) if !graphic(&query) || query.contains('#') => {
                return Err(refuse("request.query is not a query (visible ASCII, no #)"));
            }
            Some(query) => format!("{path}?{query}"),
            None => path.to_owned(),
        };
        if target.len() > limits::URI {
            return Err(refuse("the path and the query are over 4096 bytes"));
        }
        let body = self
            .body
            .map(|Typed { kind, data }| {
                if kind.is_empty()
                    || kind.len() > limits::HEADER_VALUE
                    || kind.bytes().any(|b| b != b'\t' && (b <= 0x1f || b == 0x7f))
                {
                    return Err(refuse("request.body.type is not a media type"));
                }
                if data.len() > BODY_ENCODED_MAX {
                    return Err(refuse("request.body.data is over 1 MiB"));
                }
                let bytes = crate::acme::base64::decode(&data).ok_or_else(|| {
                    refuse("request.body.data is not base64 (the standard alphabet, with padding)")
                })?;
                if bytes.len() > BODY_MAX {
                    return Err(refuse("request.body.data is over 1 MiB"));
                }
                Ok((kind, bytes))
            })
            .transpose()?;
        let client = self
            .client
            .map(|text| {
                text.parse::<IpAddr>()
                    .map(|ip| ip.to_canonical().to_string())
                    .map_err(|_| refuse("request.client is not an IP address"))
            })
            .transpose()?;
        Ok(Request {
            wire,
            host: host.to_owned(),
            method: method.to_owned(),
            target,
            fields,
            body,
            client,
        })
    }
}

#[cfg(test)]
mod tests;
