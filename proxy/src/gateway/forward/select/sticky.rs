//! The server that a cookie names: the sticky sessions of a group with `sticky`.
//!
//! The answer of a server of such a group carries a cookie that names the server, and a request that comes back with
//! that cookie is sent to that server, if it can be chosen then (`Pinned::pick`); otherwise the `balance` of the group
//! chooses, and the answer names the server that answered. A cookie is `v1.<identity>.<expiry>.<signature>`: the
//! identity of a server is the first 16 bytes of the HMAC-SHA256 of the name of the group and the place of the server
//! in it (see `hash`) under the key of the process, so it tells nothing of where the server is and no cookie of
//! another group fits; the expiry is in seconds since the epoch by the wall clock; and the signature is the
//! HMAC-SHA256 under the same key of the name of the cookie, the version, the identity and the expiry. The three
//! parts are base64url without padding, and the signature is checked, in constant time, before any other part is
//! believed. A cookie that is longer than 128 bytes, is not of this form, was made for another cookie name or by
//! another start of the proxy, has ended, or names a server that the group does not have, is no cookie at all.
//!
//! The answer gets a `Set-Cookie` only when the cookie of the request is no use as it is: the request had none that
//! fits, it named another server than the one that answered, its time is less than half of `ttl_ms` away, or it ends
//! later than `ttl_ms` from now (a `ttl_ms` that was made shorter). A `Set-Cookie` of the upstream that sets a cookie
//! of the same name is taken out of every answer of the group, whether or not one is set here, so that the cookie is
//! never set twice and the upstream cannot set it to a server of its choice.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::{constant_time, hmac};
use http::header::SET_COOKIE;
use http::{HeaderMap, HeaderValue};
use rustls::crypto::aws_lc_rs::default_provider;
use zeroize::Zeroize;

use super::hash::places;
use super::{Turn, cookie};
use crate::acme::base64;
use crate::config::{SameSite, ServerConfig, Sticky as Config};
use crate::inbound::head::trim_ows;

/// The first part of a cookie.
const VERSION: &str = "v1";
/// The most bytes of the value of a cookie that is read.
const MAX_VALUE: usize = 128;
/// The bytes of the identity of a server, and of the key.
const IDENTITY_BYTES: usize = 16;
const KEY_BYTES: usize = 32;

/// The key that signs the cookies: 32 random bytes made when the proxy starts, kept for as long as it runs and not
/// changed by a reading of the configuration. Its bytes are not shown by `Debug` and are not kept past the making of
/// the key.
#[derive(Clone)]
pub struct Secret(hmac::Key);

impl Secret {
    /// A new key from the random numbers of the provider. None: it has none.
    pub fn random() -> Option<Secret> {
        let mut bytes = [0u8; KEY_BYTES];
        let drawn = default_provider().secure_random.fill(&mut bytes).is_ok();
        let secret = drawn.then(|| Secret::of(&bytes));
        bytes.zeroize();
        secret
    }

    fn of(bytes: &[u8; KEY_BYTES]) -> Secret {
        Secret(hmac::Key::new(hmac::HMAC_SHA256, bytes))
    }

    /// A key that is the same each time, for the tests.
    #[cfg(test)]
    pub(crate) fn fixed() -> Secret {
        Secret::of(&[7; KEY_BYTES])
    }

    /// Another key, for the tests.
    #[cfg(test)]
    pub(crate) fn other() -> Secret {
        Secret::of(&[8; KEY_BYTES])
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// The seconds since the epoch by the wall clock.
pub(in crate::gateway::forward) fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The `sticky` of a group at work: its settings, the key, and the identity of each server of the group as a cookie
/// writes it.
pub(in crate::gateway::forward) struct Sticky {
    config: Config,
    secret: Secret,
    identities: Vec<String>,
}

/// The server that the cookie of a request names, and when the cookie ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::gateway::forward) struct Pinned {
    index: usize,
    expires: u64,
}

impl Pinned {
    /// The server that the cookie names, if `may` accepts it and it is in the tier that a choice is made among (see
    /// `Turn::tier`): a `backup` server that the cookie names is not used while a server that is not `backup` can be.
    pub(in crate::gateway::forward) fn pick(
        &self,
        turn: &Turn,
        may: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        turn.tier(may).has(self.index).then_some(self.index)
    }
}

impl Sticky {
    /// The `sticky` of the group called `group`, which has these `servers`, under `secret`.
    pub(in crate::gateway::forward) fn new(
        config: &Config,
        group: &str,
        servers: &[ServerConfig],
        secret: &Secret,
    ) -> Sticky {
        let identities = places(servers)
            .iter()
            .map(|place| {
                let mut message = Vec::with_capacity(7 + group.len() + 1 + place.len());
                message.extend_from_slice(b"server\0");
                message.extend_from_slice(group.as_bytes());
                message.push(0);
                message.extend_from_slice(place);
                let tag = hmac::sign(&secret.0, &message);
                let tag = tag.as_ref();
                base64::url(tag.get(..IDENTITY_BYTES).unwrap_or(tag))
            })
            .collect();
        Sticky {
            config: config.clone(),
            secret: secret.clone(),
            identities,
        }
    }

    /// The signature of a cookie of the identity and the expiry as they are written, in base64url.
    fn sign(&self, identity: &str, expires: &str) -> String {
        let mut message = Vec::with_capacity(self.config.cookie.len() + 1 + VERSION.len() + 2);
        message.extend_from_slice(self.config.cookie.as_bytes());
        message.push(0);
        message.extend_from_slice(VERSION.as_bytes());
        message.push(b'.');
        message.extend_from_slice(identity.as_bytes());
        message.push(b'.');
        message.extend_from_slice(expires.as_bytes());
        base64::url(hmac::sign(&self.secret.0, &message).as_ref())
    }

    /// The value of a cookie that names the server at `index` and ends at `expires`.
    fn value(&self, index: usize, expires: u64) -> Option<String> {
        let identity = self.identities.get(index)?;
        let expires = expires.to_string();
        let signature = self.sign(identity, &expires);
        Some(format!("{VERSION}.{identity}.{expires}.{signature}"))
    }

    /// The server that the cookie of a request with these `fields`, as the client sent them, names at `now`, in
    /// seconds since the epoch. The first cookie of the name is the one that counts: if it does not fit, the request
    /// has none. A cookie that is at its end (`now` is its expiry) has ended.
    pub(in crate::gateway::forward) fn read(&self, fields: &HeaderMap, now: u64) -> Option<Pinned> {
        let value = std::str::from_utf8(cookie(fields, &self.config.cookie)?).ok()?;
        if value.len() > MAX_VALUE {
            return None;
        }
        let mut parts = value.split('.');
        let (Some(VERSION), Some(identity), Some(expires), Some(signature), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return None;
        };
        // What the cookie says is not looked at before the signature is known to be ours. The two texts are
        // compared, which is the same as comparing the bytes that they stand for: each tag has one text.
        let expected = self.sign(identity, expires);
        constant_time::verify_slices_are_equal(expected.as_bytes(), signature.as_bytes()).ok()?;
        let expires = seconds(expires)?;
        if expires <= now {
            return None;
        }
        let index = self.identities.iter().position(|text| text == identity)?;
        Some(Pinned { index, expires })
    }

    /// Makes the head of an answer of the server at `index` fit the group: every `Set-Cookie` of the upstream that
    /// sets the cookie of the group is taken out, and one that names that server is put in if the cookie of the request
    /// (`pinned`) is no use as it is, as long as the browser keeps the cookie that is set: with `SameSite` `none` it
    /// does so only if the cookie is `Secure`, which it is when the listener ended TLS (`https`). `now` is in seconds
    /// since the epoch.
    pub(in crate::gateway::forward) fn stick(
        &self,
        fields: &mut HeaderMap,
        index: usize,
        pinned: Option<&Pinned>,
        https: bool,
        now: u64,
    ) {
        self.strip(fields);
        let settable = https || self.config.same_site != SameSite::None;
        if settable
            && self.due(index, pinned, now)
            && let Some(line) = self.set_cookie(index, now, https)
        {
            fields.append(SET_COOKIE, line);
        }
    }

    /// Whether the cookie that a request came with (`pinned`) has to be set again for an answer of the server at
    /// `index`: there was none, it names another server, less than half of the time of a cookie is left, or it ends
    /// later than a cookie that is made now would.
    fn due(&self, index: usize, pinned: Option<&Pinned>, now: u64) -> bool {
        let Some(pinned) = pinned else {
            return true;
        };
        let ttl = self.config.ttl.as_secs();
        pinned.index != index
            || pinned.expires.saturating_sub(now).saturating_mul(2) < ttl
            || pinned.expires > now.saturating_add(ttl)
    }

    /// The `Set-Cookie` that names the server at `index`, made at `now`.
    fn set_cookie(&self, index: usize, now: u64, https: bool) -> Option<HeaderValue> {
        let ttl = self.config.ttl.as_secs();
        let value = self.value(index, now.saturating_add(ttl))?;
        let mut text = format!(
            "{}={value}; Path={}; Max-Age={ttl}",
            self.config.cookie, self.config.path
        );
        if self.config.http_only {
            text.push_str("; HttpOnly");
        }
        text.push_str("; SameSite=");
        text.push_str(self.config.same_site.word());
        if let Some(domain) = &self.config.domain {
            text.push_str("; Domain=");
            text.push_str(domain);
        }
        if https {
            text.push_str("; Secure");
        }
        HeaderValue::from_str(&text).ok()
    }

    /// Takes every `Set-Cookie` that sets the cookie of the group out of `fields`; the others stay in their order.
    fn strip(&self, fields: &mut HeaderMap) {
        let name = self.config.cookie.as_bytes();
        let sets = |line: &HeaderValue| sets_cookie(line.as_bytes(), name);
        if !fields.get_all(SET_COOKIE).iter().any(sets) {
            return;
        }
        let kept: Vec<HeaderValue> = fields
            .get_all(SET_COOKIE)
            .iter()
            .filter(|line| !sets(line))
            .cloned()
            .collect();
        fields.remove(SET_COOKIE);
        for line in kept {
            fields.append(SET_COOKIE, line);
        }
    }
}

/// The seconds that `text` is: digits only, and a number that fits in 64 bits.
fn seconds(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Whether the `Set-Cookie` field `line` sets the cookie called `name`, as a browser reads it: the name is what is in
/// front of the first `=` of the part in front of the first `;`, without the blanks around it. A name is case
/// sensitive.
fn sets_cookie(line: &[u8], name: &[u8]) -> bool {
    let first = line.split(|&b| b == b';').next().unwrap_or_default();
    let Some(at) = first.iter().position(|&b| b == b'=') else {
        return false;
    };
    trim_ows(first.split_at(at).0) == name
}

#[cfg(test)]
mod tests;
