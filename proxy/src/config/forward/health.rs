//! The `health` of a group: the check that the proxy makes of every server of the group, one request at a fixed
//! interval, to find out whether the server answers (see `forward::origin`, `forward::group`).
//!
//! `health` is `{"path", "host"?, "interval_ms"?, "timeout_ms"?, "fails"?, "passes"?, "status"?}`, and a group that
//! has none is not checked. `path` has to be there, so that `"health": {}` does not start checks of `/` without a
//! word; it is a path as the path of a route is (see `route`), with no query. `host` is the `Host` of the check, a name
//! and an optional port as the host of a route is written, without a wildcard; left out, the check names the server
//! (see `forward::group::health`). `interval_ms` is the time between the starts of two checks of a server, 1000 ms to
//! 3600 s and 5000 ms if it is left out, and `timeout_ms` the time a check may take, 1 ms up to `interval_ms` and 2000
//! ms (or `interval_ms`, if that is less) if it is left out, so that a server is checked once at a time. `fails` is how many checks in a row have to fail
//! for the server to be found unhealthy, and `passes` how many in a row have to pass for it to be found healthy again,
//! each 1 to 100 and 1 if it is left out. `status` is `[from, to]`, the statuses that a passing check answers with,
//! each 100 to 599 and `from` not above `to`; left out, it is `[200, 399]`.

use std::ops::RangeInclusive;
use std::time::Duration;

use serde::Deserialize;

use super::At;
use crate::config::{ConfigError, MAX_MS, Object, ensure};
use crate::forward::rewrite::fixed_host;
use crate::route::Rule;

/// The least time between the starts of two checks of a server, in milliseconds, and what a group that leaves a time
/// out has (the time of a check, at most the interval).
const MIN_INTERVAL_MS: u64 = 1_000;
const INTERVAL_MS: u64 = 5_000;
const TIMEOUT_MS: u64 = 2_000;
/// The most checks in a row that `fails` and `passes` count.
const MOST_IN_A_ROW: u32 = 100;
const STATUSES: RangeInclusive<u16> = 200..=399;

/// The `health` of a group as it is written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawHealth {
    #[serde(default, deserialize_with = "crate::config::present")]
    path: Option<String>,
    #[serde(default, deserialize_with = "crate::config::present")]
    host: Option<String>,
    #[serde(default, deserialize_with = "crate::config::present")]
    interval_ms: Option<u64>,
    #[serde(default, deserialize_with = "crate::config::present")]
    timeout_ms: Option<u64>,
    #[serde(default, deserialize_with = "crate::config::present")]
    fails: Option<u32>,
    #[serde(default, deserialize_with = "crate::config::present")]
    passes: Option<u32>,
    #[serde(default, deserialize_with = "crate::config::present")]
    status: Option<Vec<i64>>,
}

/// The `health` of a group, checked. `host` is as it is written: the `Host` that a check names when it is left out
/// is not known here, for it depends on how a server is spoken to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Health {
    pub path: String,
    pub host: Option<String>,
    /// The time between the starts of two checks of a server.
    pub interval: Duration,
    /// The time a check may take, from the moment it is allowed to begin.
    pub timeout: Duration,
    /// How many failed checks in a row find a server unhealthy.
    pub fails: u32,
    /// How many passed checks in a row find an unhealthy server healthy again.
    pub passes: u32,
    /// The statuses of a passing check.
    pub status: RangeInclusive<u16>,
}

/// The `health` of the group at `group`, from what is written: `None` for a group that has none. When more than one
/// key is wrong, the refusal is about the first of them in the order `path`, `host`, `interval_ms`, `timeout_ms`,
/// `fails`, `passes`, `status`.
pub(super) fn check(
    group: usize,
    raw: Option<Object<RawHealth>>,
) -> Result<Option<Health>, (ConfigError, At)> {
    let Some(Object(raw)) = raw else {
        return Ok(None);
    };
    let at = |key: &'static str| move |e: ConfigError| (e, At::Group(group, Some(key)));
    let path = raw
        .path
        .ok_or(ConfigError("an upstream health has no path"))
        .map_err(at("health.path"))?;
    // The path of a route has no `?`, so the check cannot be made to carry a query.
    ensure(
        Rule::forward(None, Some(path.as_str())).is_ok(),
        "an upstream health path is malformed",
    )
    .map_err(at("health.path"))?;
    if let Some(host) = &raw.host {
        ensure(
            fixed_host(host).is_ok(),
            "an upstream health host is malformed",
        )
        .map_err(at("health.host"))?;
    }
    let interval = raw.interval_ms.unwrap_or(INTERVAL_MS);
    ensure(
        (MIN_INTERVAL_MS..=MAX_MS).contains(&interval),
        "an upstream health interval_ms is out of range",
    )
    .map_err(at("health.interval_ms"))?;
    let timeout = raw.timeout_ms.unwrap_or(TIMEOUT_MS.min(interval));
    ensure(
        (1..=MAX_MS).contains(&timeout),
        "an upstream health timeout_ms is out of range",
    )
    .map_err(at("health.timeout_ms"))?;
    ensure(
        timeout <= interval,
        "an upstream health timeout_ms is above its interval_ms",
    )
    .map_err(at("health.timeout_ms"))?;
    let fails = raw.fails.unwrap_or(1);
    ensure(
        (1..=MOST_IN_A_ROW).contains(&fails),
        "an upstream health fails is out of range",
    )
    .map_err(at("health.fails"))?;
    let passes = raw.passes.unwrap_or(1);
    ensure(
        (1..=MOST_IN_A_ROW).contains(&passes),
        "an upstream health passes is out of range",
    )
    .map_err(at("health.passes"))?;
    Ok(Some(Health {
        path,
        host: raw.host,
        interval: Duration::from_millis(interval),
        timeout: Duration::from_millis(timeout),
        fails,
        passes,
        status: statuses(raw.status).map_err(at("health.status"))?,
    }))
}

/// The statuses of a passing check: `[from, to]`, each 100 to 599, or the default.
fn statuses(raw: Option<Vec<i64>>) -> Result<RangeInclusive<u16>, ConfigError> {
    let Some(raw) = raw else {
        return Ok(STATUSES);
    };
    let range = match raw.as_slice() {
        &[from, to] => u16::try_from(from).ok().zip(u16::try_from(to).ok()),
        _ => None,
    };
    match range {
        Some((from, to)) if (100..=599).contains(&from) && from <= to && to <= 599 => Ok(from..=to),
        _ => Err(ConfigError(
            "an upstream health status is not a range of 100 to 599",
        )),
    }
}
