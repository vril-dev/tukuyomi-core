//! The list of addresses that the proxy turns away (see `table` for how it is read, `store` for where the chosen one
//! is kept and `watch` for how the proxy follows the choice), and the one value of it that every connection shares
//! (`Reputation`).
//!
//! `Reputation` is made once, when the proxy starts, from the `reputation_store` of the configuration and the list
//! that the store has chosen then; it is there whether or not any host has `reputation` on, and a reading of the
//! configuration file again does not make it again (`reputation_store` cannot change while the proxy runs). It holds
//! the networks that the list does not turn away, how old a list may be before it is called old, the table of the
//! list that is in use and how many times the check of the store failed. `watch` is the only writer of the table: it
//! replaces the table whole when the store chooses another list. A request that is asked about the list (see
//! `policy::check`) takes a handle to the table that is in use for as long as the search takes, so a table that is
//! replaced is not freed under a search and is not held by a request that has been answered.

pub mod command;
mod store;
mod table;
mod watch;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

pub use store::{Selection, Store};
pub use table::ListError;
pub(crate) use table::MAX_BYTES;
use table::Table;
pub use watch::watch;

use crate::config::ReputationStore;
use crate::forward::client_ip::{Cidr, trusts};
use crate::log::counters::Counter;

/// What the store has chosen: the directory looked at, and the choice read whole (see `Store`).
pub(crate) fn load(settings: &ReputationStore) -> Result<Selection, ListError> {
    Store::open(&settings.dir)?.selection()
}

/// The list in use: the table made of it, its SHA-256, and when the store last said that it is the chosen one.
struct Applied {
    table: Arc<Table>,
    sha256: [u8; 32],
    checked: SystemTime,
}

/// The list of the reputation store as the proxy uses it (see the module documentation).
pub struct Reputation {
    /// The directory of the store, for `watch`.
    dir: PathBuf,
    /// The networks that the list does not turn away.
    exempt: Vec<Cidr>,
    max_age: Duration,
    /// The list in use; none while the store has chosen none that was read.
    applied: RwLock<Option<Applied>>,
    /// The checks of the store, while the proxy runs, that failed (see `watch`).
    reload_errors: Counter,
}

/// What `/metrics` shows of the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing {
    /// A list is in use.
    pub loaded: bool,
    /// How long ago the store said that the list in use is the chosen one; none when no list is in use or the clock
    /// is before that time.
    pub age: Option<Duration>,
    /// The list in use is as old as `max_age_ms` or older; none when `age` is none.
    pub stale: Option<bool>,
    pub reload_errors: u64,
}

impl Reputation {
    /// The value for the store `settings`, with the list that `selection` says is chosen, if any.
    pub fn new(settings: &ReputationStore, selection: Selection) -> Reputation {
        let applied = match selection {
            Selection::Unchosen => None,
            Selection::Chosen(chosen) => Some(Applied {
                table: Arc::new(chosen.table),
                sha256: chosen.sha256,
                checked: chosen.checked,
            }),
        };
        Reputation {
            dir: settings.dir.clone(),
            exempt: settings.exempt_cidrs.clone(),
            max_age: settings.max_age,
            applied: RwLock::new(applied),
            reload_errors: Counter::default(),
        }
    }

    /// Whether the list turns `client`, the address that stands for the client of a request (see
    /// `forward::client_ip`), away: it is in the list and is neither an exception nor an address that is not
    /// reachable from the Internet (see `special`). No list in use turns nobody away.
    pub fn blocks(&self, client: IpAddr) -> bool {
        if trusts(&self.exempt, client) {
            return false;
        }
        // The handle is taken under the lock and the search is made after it is given back.
        let table = self
            .applied
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|applied| Arc::clone(&applied.table));
        table.is_some_and(|table| table.blocks(client))
    }

    /// What `/metrics` shows, with `now` as the time.
    pub fn standing(&self, now: SystemTime) -> Standing {
        self.applied_standing(now).1
    }

    /// The SHA-256 of the list in use and what `/metrics` shows, with `now` as the time, both read under the one
    /// lock, so that they tell of the same list.
    pub(crate) fn applied_standing(&self, now: SystemTime) -> (Option<[u8; 32]>, Standing) {
        let applied = self.applied.read().unwrap_or_else(PoisonError::into_inner);
        let age = applied
            .as_ref()
            .and_then(|applied| now.duration_since(applied.checked).ok());
        let standing = Standing {
            loaded: applied.is_some(),
            age,
            stale: age.map(|age| age >= self.max_age),
            reload_errors: self.reload_errors.get(),
        };
        (applied.as_ref().map(|applied| applied.sha256), standing)
    }

    /// The SHA-256 of the list in use.
    fn sha256(&self) -> Option<[u8; 32]> {
        self.applied
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|applied| applied.sha256)
    }

    /// Puts `table`, the list `sha256` that the store chose at `checked`, in use. The table that was in use is freed
    /// after the lock is given back.
    fn replace(&self, sha256: [u8; 32], table: Table, checked: SystemTime) {
        let new = Applied {
            table: Arc::new(table),
            sha256,
            checked,
        };
        let old = self
            .applied
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(new);
        drop(old);
    }

    /// The store chose the list in use again at `checked`: only the time changes. A list that is not the one in use is
    /// left as it is.
    fn confirm(&self, sha256: [u8; 32], checked: SystemTime) {
        let mut applied = self.applied.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(applied) = applied.as_mut().filter(|applied| applied.sha256 == sha256) {
            applied.checked = checked;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
