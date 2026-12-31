//! The call of the host for a response: `submit_response` checks what the inspector could not read faithfully, and
//! makes the work item of the response (the request that is made for it, then the response).
#![forbid(unsafe_code)]

use std::time::Instant;

use crate::limits;
use crate::protocol::codec::{self, MAX_BODY};
use crate::requests::state::{self, Resp, SubmitError};

use super::{Refused, ReqId, Response, Supervisor};

impl Supervisor {
    /// Takes one response. What cannot be inspected faithfully is refused here (`Refused::Unsupported`) and never
    /// becomes `Allow`: a status of 1xx, a coded body (`Content-Encoding` other than `identity`), a `Transfer-Encoding` that is not a lone `chunked`, a
    /// `Content-Length` that does not fit the bytes, a body of a type that `limits::response_type` does not know, a body
    /// over `limits::RESPONSE_BODY`. The request of the response is the method, the path, the protocol and the Host:
    /// a path with a query is refused, so that no value of a query reaches the inspector. Only the engine Coraza
    /// reads a response: the inspector of ModSecurity has no response phase and would end at the first frame, so a
    /// supervisor of that engine refuses every response. The result comes out of
    /// `poll` like the result of a request: `Block` has the phase 3 or 4 of the response phase that decided, and
    /// `Detected` the match that the rules only detected.
    pub fn submit_response(&mut self, r: &Response<'_>) -> Result<ReqId, Refused> {
        if self.cfg.engine != crate::engine::Engine::Coraza {
            return Err(Refused::Unsupported("engine"));
        }
        if r.body.len() > limits::RESPONSE_BODY {
            return Err(Refused::Unsupported("body over the response limit"));
        }
        if r.body_cut && r.body.is_empty() {
            return Err(Refused::Invalid("cut body without bytes"));
        }
        if r.path.iter().any(|&b| b == b'?' || b == b'#') {
            return Err(Refused::Invalid("path with a query"));
        }
        if r.status < 200 || r.status > 599 {
            return Err(Refused::Unsupported("status"));
        }
        // The request that the rules of the response may look at: no body, and the Host field when there is one.
        let field = [(b"Host".as_slice(), r.host)];
        let host: &[(&[u8], &[u8])] = if r.host.is_empty() { &[] } else { &field };
        let begin = codec::encode_tx_begin(&codec::TxBegin {
            client_addr: r.client_addr,
            client_port: r.client_port,
            server_addr: r.server_addr,
            server_port: r.server_port,
            method: r.method,
            uri: r.path,
            proto: r.proto,
            declared: 0,
            headers: host,
        })
        .map_err(|e| Refused::Invalid(e.0))?;
        let declared = r.body.len() as u64; // at most RESPONSE_BODY, checked above
        let resp_begin = codec::encode_resp_begin(&codec::RespBegin {
            status: r.status,
            proto: r.resp_proto,
            declared,
            headers: r.headers,
        })
        .map_err(|e| Refused::Invalid(e.0))?;
        let header = |name: &'static [u8]| {
            r.headers
                .iter()
                .filter(move |h| h.0.eq_ignore_ascii_case(name))
        };
        // The bytes given are the decoded body, so a coding that is still on it cannot be inspected. A lone `chunked`
        // is the framing of a body without a length and is let in, as a field and without a `Content-Length`.
        let mut codings = header(b"transfer-encoding");
        if let Some(coding) = codings.next()
            && (codings.next().is_some()
                || !coding.1.eq_ignore_ascii_case(b"chunked")
                || header(b"content-length").next().is_some())
        {
            return Err(Refused::Unsupported("transfer-encoding"));
        }
        // `identity` is no coding, whatever the number of its lines.
        if header(b"content-encoding")
            .any(|coding| !coding.1.trim_ascii().eq_ignore_ascii_case(b"identity"))
        {
            return Err(Refused::Unsupported("content-encoding"));
        }
        let mut lengths = header(b"content-length");
        if let Some(first) = lengths.next() {
            let n = (!first.1.is_empty() && first.1.iter().all(u8::is_ascii_digit))
                .then(|| std::str::from_utf8(first.1).ok()?.parse::<u64>().ok())
                .flatten();
            // The length of a body that goes on is more than the bytes given.
            let same = n.is_some_and(|n| {
                if r.body_cut {
                    n > declared
                } else {
                    n == declared
                }
            });
            if lengths.next().is_some() || !same {
                return Err(Refused::Unsupported("content-length"));
            }
        }
        if !r.body.is_empty() {
            let mut types = header(b"content-type");
            let known = match (types.next(), types.next()) {
                (Some(t), None) => {
                    let essence =
                        t.1.split(|&b| b == b';')
                            .next()
                            .unwrap_or_default()
                            .trim_ascii();
                    limits::response_type(essence)
                }
                _ => false,
            };
            if !known {
                return Err(Refused::Unsupported("content-type"));
            }
        }
        let body: Vec<Vec<u8>> = r.body.chunks(MAX_BODY).map(<[u8]>::to_vec).collect();
        match self.engine.submit(
            Instant::now(),
            state::Request {
                begin,
                body: Vec::new(),
                cut: false,
                resp: Some(Resp {
                    begin: resp_begin,
                    body,
                }),
            },
        ) {
            Ok(id) => Ok(id),
            Err(SubmitError::Full) => Err(Refused::Full),
            Err(SubmitError::IdsExhausted) => Err(Refused::IdsExhausted),
        }
    }
}
