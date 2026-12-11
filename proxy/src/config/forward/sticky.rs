//! The `sticky` of a group: the cookie that brings a client back to the server that answered it before (see
//! `forward::select`).
//!
//! `sticky` is `{"cookie"?, "ttl_ms"?, "path"?, "domain"?, "same_site"?, "http_only"?}`, and a group that has none
//! sets no cookie; `"sticky": {}` is a `sticky` with every default. `cookie` is the name of the cookie, 1 to 64 token
//! characters; left out, it is `tky_lb_` and the name of the group (lowercase letters and digits as they are, every
//! other character as `_`) without the `_` at its end, cut to 64 characters, so that the cookies of two groups are
//! told apart. No two groups have the same cookie. `ttl_ms` is how long a cookie lasts, whole seconds from 1 s to 30
//! days, and 1 day if it is left out. `path` is the `Path` of the cookie, `/` if it is left out, and otherwise it
//! starts with `/` and is at most 256 visible ASCII characters without `;` and `,`. `domain` is the `Domain` of the
//! cookie, a name as the host of a route is written, without a port or a wildcard; left out, the cookie has none and
//! is for the host of the request alone. `same_site` is `lax` (if it is left out), `strict` or `none`, and
//! `http_only` is `true` if it is left out.

use std::collections::BTreeSet;
use std::time::Duration;

use serde::Deserialize;

use super::{Address, At, GroupConfig};
use crate::config::{ConfigError, Object, ensure};
use crate::forward::rewrite::fixed_host;
use crate::forward::tls::Settings;
use crate::inbound::head::is_token;

/// What the name of a cookie that a group has by default starts with.
const PREFIX: &str = "tky_lb_";
/// The most bytes of the name of a cookie.
const MAX_COOKIE: usize = 64;
/// How long a cookie lasts, in milliseconds: the least, the most, and what a group that leaves it out has.
const MIN_TTL_MS: u64 = 1_000;
const MAX_TTL_MS: u64 = 2_592_000_000;
const TTL_MS: u64 = 86_400_000;
/// The most bytes of the `Path` of the cookie.
const MAX_PATH: usize = 256;

/// The `sticky` of a group as it is written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawSticky {
    #[serde(default, deserialize_with = "crate::config::present")]
    cookie: Option<String>,
    #[serde(default, deserialize_with = "crate::config::present")]
    ttl_ms: Option<u64>,
    #[serde(default, deserialize_with = "crate::config::present")]
    path: Option<String>,
    #[serde(default, deserialize_with = "crate::config::present")]
    domain: Option<String>,
    #[serde(default, deserialize_with = "crate::config::present")]
    same_site: Option<String>,
    #[serde(default, deserialize_with = "crate::config::present")]
    http_only: Option<bool>,
}

/// The `SameSite` attribute of the cookie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SameSite {
    Lax,
    Strict,
    None,
}

impl SameSite {
    /// The word that the attribute is written with.
    pub fn word(self) -> &'static str {
        match self {
            SameSite::Lax => "Lax",
            SameSite::Strict => "Strict",
            SameSite::None => "None",
        }
    }
}

/// The `sticky` of a group, checked: every key has its value, the default if it was left out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sticky {
    pub cookie: String,
    /// How long a cookie lasts: whole seconds.
    pub ttl: Duration,
    pub path: String,
    pub domain: Option<String>,
    pub same_site: SameSite,
    pub http_only: bool,
}

/// The `sticky` of the group at `group`, called `name`, from what is written: `None` for a group that has none. When
/// more than one key is wrong, the refusal is about the first of them in the order `cookie`, `ttl_ms`, `path`,
/// `domain`, `same_site`.
pub(super) fn check(
    group: usize,
    name: &str,
    raw: Option<Object<RawSticky>>,
) -> Result<Option<Sticky>, (ConfigError, At)> {
    let Some(Object(raw)) = raw else {
        return Ok(None);
    };
    let at = |key: &'static str| move |e: ConfigError| (e, At::Group(group, Some(key)));
    let cookie = match raw.cookie {
        Some(cookie) => {
            ensure(
                (1..=MAX_COOKIE).contains(&cookie.len()) && cookie.bytes().all(is_token),
                "an upstream sticky cookie is not a name of 1 to 64 token characters",
            )
            .map_err(at("sticky.cookie"))?;
            cookie
        }
        None => default_cookie(name),
    };
    let ttl = raw.ttl_ms.unwrap_or(TTL_MS);
    ensure(
        (MIN_TTL_MS..=MAX_TTL_MS).contains(&ttl) && ttl.is_multiple_of(1_000),
        "an upstream sticky ttl_ms is not whole seconds from 1 s to 30 days",
    )
    .map_err(at("sticky.ttl_ms"))?;
    let path = raw.path.unwrap_or_else(|| "/".to_owned());
    ensure(
        path.starts_with('/')
            && path.len() <= MAX_PATH
            && path
                .bytes()
                .all(|b| (0x21..=0x7e).contains(&b) && b != b';' && b != b','),
        "an upstream sticky path is malformed",
    )
    .map_err(at("sticky.path"))?;
    if let Some(domain) = &raw.domain {
        // The host of a route may have a port; the domain of a cookie may not.
        ensure(
            !domain.contains(':') && fixed_host(domain).is_ok(),
            "an upstream sticky domain is malformed",
        )
        .map_err(at("sticky.domain"))?;
    }
    let same_site = match raw.same_site.as_deref() {
        None | Some("lax") => SameSite::Lax,
        Some("strict") => SameSite::Strict,
        Some("none") => SameSite::None,
        Some(_) => {
            return Err(at("sticky.same_site")(ConfigError(
                "an upstream sticky same_site is not lax, strict or none",
            )));
        }
    };
    Ok(Some(Sticky {
        cookie,
        ttl: Duration::from_millis(ttl),
        path,
        domain: raw.domain,
        same_site,
        http_only: raw.http_only.unwrap_or(true),
    }))
}

/// The name of the cookie of a group called `name` that writes none: `PREFIX` and the name with every character that
/// is not a letter or a digit made `_` and the letters lowercase, the `_` at its end taken off, and cut to 64. The
/// name of a group is 1 to 64 letters, digits, `-` and `_`, so the result is ASCII.
fn default_cookie(name: &str) -> String {
    let mut cookie = String::from(PREFIX);
    cookie.extend(name.chars().map(|c| {
        if c.is_ascii_alphanumeric() {
            c.to_ascii_lowercase()
        } else {
            '_'
        }
    }));
    cookie.truncate(cookie.trim_end_matches('_').len());
    cookie.truncate(MAX_COOKIE);
    cookie
}

/// Checks that no two groups have the same cookie: a client of two groups that are chosen by routes of one host would
/// be sent from one to the other by every answer, each one taking the cookie of the other for a cookie that does not
/// fit. The refusal is about the cookie of the later group.
pub(super) fn cookies_apart(
    groups: &[GroupConfig<Address, Settings>],
) -> Result<(), (ConfigError, At)> {
    let mut seen = BTreeSet::new();
    for (at, group) in groups.iter().enumerate() {
        if let Some(sticky) = &group.sticky
            && !seen.insert(sticky.cookie.as_str())
        {
            return Err((
                ConfigError("two upstream groups have the same sticky cookie"),
                At::Group(at, Some("sticky.cookie")),
            ));
        }
    }
    Ok(())
}
