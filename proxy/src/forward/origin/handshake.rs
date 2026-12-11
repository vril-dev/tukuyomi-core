//! The handshake of a WebSocket as it is sent to the upstream.
//!
//! The upstream speaks HTTP/1.1 only. A client of HTTP/1.1 sends the handshake itself (`Upgrade: websocket` and a
//! `Sec-WebSocket-Key`), and it is sent on as the client wrote it: the client has the key, and it is the client that
//! checks the `Sec-WebSocket-Accept` of the 101. A client of HTTP/2 or of HTTP/3 opens the WebSocket with an extended
//! CONNECT (RFC 8441, RFC 9220), which has no key and takes no accept, so for it the proxy writes the handshake: it
//! makes the key, and it checks the accept of the 101 itself, for the 101 is the only answer to a CONNECT that the
//! client is given a 2xx for (see `check_switch`). The key is made once for a request, before the first try, so a try
//! on another server sends the same key.

use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use http::HeaderValue;
use rustls::crypto::aws_lc_rs::default_provider;

use super::OriginError;
use crate::acme::base64;

/// The random bytes of a key, before they are written in base64 (RFC 6455, 4.1).
const KEY_BYTES: usize = 16;
/// What the accept is made from, after the key (RFC 6455, 1.3).
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// How the client asks for a WebSocket, when it does and the route lets one through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Websocket {
    /// The handshake of HTTP/1.1 (`Upgrade`), which goes on as the client wrote it.
    Upgrade,
    /// An extended CONNECT of HTTP/2 or of HTTP/3, which the proxy turns into a handshake of its own.
    Connect,
}

/// The handshake that is sent to the upstream.
pub(super) enum Handshake {
    Upgrade,
    /// The handshake that the proxy writes, with its key.
    Connect(Key),
}

impl Handshake {
    /// The handshake for `websocket`. `Local` if a key is wanted and the provider has no random number: no server is
    /// at fault.
    pub(super) fn new(websocket: Websocket) -> Result<Handshake, OriginError> {
        match websocket {
            Websocket::Upgrade => Ok(Handshake::Upgrade),
            Websocket::Connect => Key::new().map(Handshake::Connect).ok_or(OriginError::Local),
        }
    }
}

/// The `Sec-WebSocket-Key` of a handshake: 16 random bytes in base64, 24 characters.
pub(super) struct Key(HeaderValue);

impl Key {
    /// A new key. `None` if the provider has no random number.
    fn new() -> Option<Key> {
        let mut random = [0u8; KEY_BYTES];
        default_provider().secure_random.fill(&mut random).ok()?;
        HeaderValue::from_str(&base64::standard(&random))
            .ok()
            .map(Key)
    }

    /// The value of the `Sec-WebSocket-Key` field.
    pub(super) fn value(&self) -> HeaderValue {
        self.0.clone()
    }

    /// Whether `line`, the only `Sec-WebSocket-Accept` field of an answer, is the accept of this key: the base64 of the
    /// SHA-1 of the key and the GUID. An answer without the field has no accept.
    pub(super) fn accepts(&self, line: Option<&HeaderValue>) -> bool {
        let mut context = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        context.update(self.0.as_bytes());
        context.update(GUID);
        let accept = base64::standard(context.finish().as_ref());
        line.is_some_and(|line| line.as_bytes() == accept.as_bytes())
    }

    /// The key that `text` is, for the tests.
    #[cfg(test)]
    pub(super) fn of(text: &str) -> Key {
        Key(HeaderValue::from_str(text).unwrap())
    }
}

#[cfg(test)]
mod tests;
