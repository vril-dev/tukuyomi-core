//! The `reputation_store` object at the top of the main file: where the list of addresses to turn away is kept (see
//! `policy::reputation`), how old the list may get before it is called old, and the networks whose requests the list
//! does not turn away. It is `{"dir", "max_age_ms"?, "exempt_cidrs"?}`.
//!
//! `dir` is an absolute clean path of at most 3840 bytes, as the `dir` of the rules store is written; the operator
//! makes the directory, which is for the store alone: no other file may be in it, a configuration file or a key
//! included (see `policy::reputation::store` for what it has to be), and no other place of the
//! configuration may be the same or inside it or around it (see `places`). `max_age_ms` is 60000 to 2592000000 and
//! left out it is 86400000 (24 hours): a list that was put in longer ago than that is old, which a metric tells and
//! a line in the record says; it turns away as before. `exempt_cidrs` is a list of at most 256 networks, written as
//! those of `trusted_proxies`, none of them `/0`, and left out it is empty: the list does not turn away a request
//! from these addresses (the client, as `forward::client_ip` finds it). A single address is written with `/32` or
//! `/128`.

use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;

use crate::config::{ConfigError, MAX_STORE_DIR, clean_abs, ensure, networks, present};
use crate::forward::client_ip::Cidr;

/// The shortest and the longest `max_age_ms`, and the one that a file that leaves it out has.
const MIN_AGE_MS: u64 = 60_000;
const MAX_AGE_MS: u64 = 2_592_000_000;
const DEFAULT_AGE_MS: u64 = 86_400_000;

/// The `reputation_store` object, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReputationStore {
    pub dir: PathBuf,
    pub max_age: Duration,
    /// The networks that the list does not turn away, in the order they are written.
    pub exempt_cidrs: Vec<Cidr>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::config) struct RawReputationStore {
    dir: String,
    #[serde(default, deserialize_with = "present")]
    max_age_ms: Option<u64>,
    #[serde(default)]
    exempt_cidrs: Vec<String>,
}

/// Checks the object in the order `dir`, `max_age_ms`, `exempt_cidrs`.
pub(in crate::config) fn check(raw: RawReputationStore) -> Result<ReputationStore, ConfigError> {
    let dir = PathBuf::from(raw.dir);
    ensure(
        clean_abs(&dir) && dir.as_os_str().len() <= MAX_STORE_DIR,
        "reputation_store dir is not an absolute clean path of at most 3840 bytes",
    )?;
    let age = raw.max_age_ms.unwrap_or(DEFAULT_AGE_MS);
    ensure(
        (MIN_AGE_MS..=MAX_AGE_MS).contains(&age),
        "reputation_store max_age_ms is not 60000 to 2592000000",
    )?;
    let exempt_cidrs = networks(
        &raw.exempt_cidrs,
        "reputation_store exempt_cidrs has more than 256 entries",
        "reputation_store exempt_cidrs has an entry that is not a network",
    )?;
    ensure(
        !exempt_cidrs.iter().any(Cidr::is_everything),
        "reputation_store exempt_cidrs has a /0 network",
    )?;
    Ok(ReputationStore {
        dir,
        max_age: Duration::from_millis(age),
        exempt_cidrs,
    })
}
