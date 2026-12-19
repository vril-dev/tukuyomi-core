//! The route of the reputation list, `GET /api/reputation`: which list the reputation store has chosen, and which list
//! the proxy uses. They are two things that are told apart: the store is where a command puts a list, and the proxy
//! follows its choice a moment later, or does not (the list is refused, or the proxy is not running).
//!
//! The answer is `{"configured": false}` when the configuration has no `reputation_store`, and then neither the store
//! nor the proxy is looked at. Otherwise it is `{"configured": true, "current", "proxy"}`:
//! - `current` is `null` while nothing has been put in the store; else `{"sha256", "checked_at_ms", "age_ms", "stale",
//!   "ipv4_ranges", "ipv6_ranges", "allowed"}`: the SHA-256 of the chosen list, the time that the store last said it is
//!   the chosen one (the time of its record `current`, in milliseconds since the epoch), the milliseconds since then,
//!   whether that is `max_age_ms` or more, the ranges the list keeps for each family, and the allow lines that it had
//!   and that were left out. The chosen list is read whole and checked, as the proxy checks it when it uses it, to
//!   tell the numbers. `age_ms` and `stale` are `null` when the clock is before the time of the record, and
//!   `checked_at_ms` is `null` for a time of the record that is before the epoch.
//! - `proxy` is what the control socket says of the proxy: `{"enabled", "applied", "age_ms", "stale"}`, whether the
//!   configuration in force or some host policy of it has `reputation` on, the SHA-256 of the list that the proxy
//!   uses (`null` while it uses none), and the same age and oldness, of that list, as it says them. It is `null` when
//!   the proxy cannot be reached, does not tell (a proxy of an older version, or one that has no reputation store),
//!   or tells what is not a state. The two parts are read at two moments, and are not one state.
//!
//! A store that cannot be read or is not sound (it is not a directory of its own, a file in it is not what it should
//! be, a list is missing or differs from its record, a list is not one) is 503, with a fixed sentence and nothing of
//! why: what is shown of an earlier moment is not kept. So is a request that comes while another one reads the store
//! (the reading is one at a time; see `Waf::reading`). The route does not write the store, does not fetch anything and
//! takes no lock of the store: a command that puts a list in is not held up by it, and the reading looks once more when
//! it has met the command between two of its steps. The reading is done by the thread of the request, which goes on
//! when the answer has timed out, and the slot is given back only when the reading is done.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::StatusCode;
use serde_json::{Value, json};

use super::Waf;
use super::control::ReputationStatus;
use crate::admin::server::Answer;
use crate::policy::reputation::{Selection, Store};
use crate::rules::bundle::hex;

/// The milliseconds of `time`, if they are a number that `u64` holds.
fn millis(time: Duration) -> Option<u64> {
    u64::try_from(time.as_millis()).ok()
}

/// The milliseconds since the epoch of `at`, if it is not before the epoch.
fn epoch_ms(at: SystemTime) -> Option<u64> {
    at.duration_since(UNIX_EPOCH).ok().and_then(millis)
}

/// The age of a list that was last said to be the chosen one at `checked`, at the time `now`, and whether it is as old
/// as `max_age` or older: the comparison is of the times and not of the milliseconds that are shown. Neither is known
/// if `now` is before `checked`.
fn age_of(checked: SystemTime, now: SystemTime, max_age: Duration) -> (Option<u64>, Option<bool>) {
    let known = now
        .duration_since(checked)
        .ok()
        .and_then(|age| Some((age, millis(age)?)));
    match known {
        Some((age, ms)) => (Some(ms), Some(age >= max_age)),
        None => (None, None),
    }
}

/// What the proxy says of its list, as the route shows it.
fn proxy_of(status: ReputationStatus) -> Value {
    json!({
        "enabled": status.enabled,
        "applied": status.applied.map(|sha256| hex(&sha256)),
        "age_ms": status.age_ms,
        "stale": status.stale,
    })
}

impl Waf {
    pub(super) fn reputation(&self) -> Answer {
        let Some((dir, max_age)) = &self.reputation else {
            return Answer::json(StatusCode::OK, json!({"configured": false}));
        };
        // The table that the list is made into, and the slot, are given back before the proxy is asked.
        let current = {
            let _slot = match self.reading() {
                Ok(slot) => slot,
                Err(busy) => return busy,
            };
            let selection = match Store::open(dir).and_then(|store| store.selection()) {
                Ok(selection) => selection,
                Err(_) => return Answer::unavailable(),
            };
            match selection {
                Selection::Unchosen => Value::Null,
                Selection::Chosen(chosen) => {
                    let (age_ms, stale) = age_of(chosen.checked, SystemTime::now(), *max_age);
                    json!({
                        "sha256": hex(&chosen.sha256),
                        "checked_at_ms": epoch_ms(chosen.checked),
                        "age_ms": age_ms,
                        "stale": stale,
                        "ipv4_ranges": chosen.counts.v4_ranges,
                        "ipv6_ranges": chosen.counts.v6_ranges,
                        "allowed": chosen.counts.allowed,
                    })
                }
            }
        };
        let proxy = self
            .control
            .status()
            .state()
            .and_then(|status| status.reputation)
            .map(proxy_of);
        Answer::json(
            StatusCode::OK,
            json!({"configured": true, "current": current, "proxy": proxy}),
        )
    }
}

#[cfg(test)]
mod tests;
