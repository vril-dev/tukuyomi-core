//! What keeps one run of `acme renew` apart from another, and keeps a host that the CA refuses from being asked again and
//! again. Both are files of `challenge_dir`, which only this command writes, and neither is the name of a token (a token
//! has no `.`), so the proxy never reads them.
//!
//! `.lock` is taken, without waiting, right before the first file of a challenge is written (see `Held`), and held to the
//! end of the run: a run that has nothing to order, one that fails before the CA is asked, and one that finds every
//! certificate `valid` never take it, so a directory that is not there yet is no fault for them, as it was not before.
//! A run with a version (an operator's, or one that the admin process asked for) that does not get it ends that
//! certificate with `another acme renew is running`; the run without a version (the timer) tries once a second for up to
//! 60 seconds, so that a run of an operator at the time of the timer does not cost a day.
//!
//! `.failed` holds, for each host, the times of its last failed validations, at most 3 of them, none older than an hour,
//! one line `<host> <seconds since the epoch> ...` each, at most 512 hosts. A failure counts only when the CA was asked
//! to check the host and did not find the challenge right (see `Session::challenged`): a CA that cannot be reached, a
//! file that cannot be read or written, a refused configuration and a lock that is held count for nothing, and are tried
//! again at once. A run with a version does not ask the CA for a site one of whose hosts has failed 3 times in the last
//! hour, and says from when a new try is allowed (the oldest of the 3 times, and an hour); the run without a version is
//! not refused, but its failures count. The CA counts the failed validations of a host for each hour and stops an
//! account that has too many, and a person who tries the same wrong host again, a process that was taken over, and a
//! version that is saved again and again (each save is a new version, but the hosts are the same) would use them up. The
//! file is written under the lock, replaced whole (see `files::replace`), and read as what is not trusted: a line that is
//! not of the form is left out, and so is a file that is not a regular file or is over 256 KiB. A time that is after the
//! clock is not counted, so a clock that was set back does not shut a host out for days.

use std::fs::TryLockError;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::time::{Instant, sleep};

use super::files::replace;
use crate::rules::file_store::{LockedFile, open_lock_file, read_regular};
use crate::rules::store::StoreError;

const LOCK: &str = ".lock";
const FAILED: &str = ".failed";
/// The most failures that a host may have in `WINDOW`, and that are kept for it.
pub const LIMIT: usize = 3;
/// How far back a failure counts, in seconds.
pub const WINDOW: i64 = 3600;
/// The most hosts of the record.
const MOST: usize = 512;
/// The longest record in bytes.
const MAX_FILE: u64 = 256 * 1024;
/// The longest host in bytes.
const MAX_HOST: usize = 253;
/// How long a run without a version waits for the lock, and how often it tries.
pub const WAIT: Duration = Duration::from_secs(60);
const EVERY: Duration = Duration::from_secs(1);

/// Why the lock was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Another run holds it.
    Held,
    /// The file cannot be opened or locked.
    Cannot,
}

/// The lock of a run, held until it is dropped, and the record that is written under it.
pub struct Guard {
    dir: PathBuf,
    _lock: LockedFile,
}

impl Guard {
    /// Takes the lock for the files of `dir` without waiting.
    pub fn take(dir: &Path) -> Result<Guard, Refused> {
        let file = open_lock_file(
            &dir.join(LOCK),
            StoreError("cannot open"),
            StoreError("not regular"),
        )
        .map_err(|_| Refused::Cannot)?;
        match LockedFile::try_lock(file) {
            Ok(lock) => Ok(Guard {
                dir: dir.to_path_buf(),
                _lock: lock,
            }),
            Err(TryLockError::WouldBlock) => Err(Refused::Held),
            Err(TryLockError::Error(_)) => Err(Refused::Cannot),
        }
    }

    /// Notes that the CA found the challenge of each of `hosts` wrong at `now`.
    pub fn failed(&self, hosts: &[String], now: i64) -> std::io::Result<()> {
        let mut records = read(&self.dir, now);
        for host in hosts.iter().map(|host| host.to_ascii_lowercase()) {
            if host.is_empty()
                || host.len() > MAX_HOST
                || !host.bytes().all(|b| b.is_ascii_graphic())
            {
                continue;
            }
            match records.iter_mut().find(|(name, _)| *name == host) {
                Some((_, times)) => times.push(now),
                None => records.push((host, vec![now])),
            }
        }
        for (_, times) in &mut records {
            let extra = times.len().saturating_sub(LIMIT);
            times.drain(..extra);
        }
        // The hosts that failed longest ago go first.
        records.sort_by_key(|(_, times)| times.last().copied());
        let extra = records.len().saturating_sub(MOST);
        records.drain(..extra);
        let text: String = records
            .iter()
            .map(|(host, times)| {
                let times: Vec<String> = times.iter().map(i64::to_string).collect();
                format!("{host} {}\n", times.join(" "))
            })
            .collect();
        replace(&self.dir.join(FAILED), text.as_bytes())
    }
}

/// The host of `hosts` that the CA is not asked about until the latest time, and that time: seconds since the epoch. None:
/// no host has failed `LIMIT` times within the last `WINDOW` seconds before `now`.
pub fn held_until(dir: &Path, hosts: &[String], now: i64) -> Option<(String, i64)> {
    let records = read(dir, now);
    hosts
        .iter()
        .filter_map(|host| {
            let host = host.to_ascii_lowercase();
            let (_, times) = records.iter().find(|(name, _)| *name == host)?;
            let counted: Vec<i64> = times.iter().copied().filter(|time| *time <= now).collect();
            // The oldest of the last `LIMIT` leaves the hour first.
            let oldest = counted.get(counted.len().checked_sub(LIMIT)?)?;
            Some((host, oldest.saturating_add(WINDOW)))
        })
        .max_by_key(|(_, until)| *until)
}

/// The lines of the record that are of the form, with the times that are within `WINDOW` of `now` (one that is after
/// `now` is kept, and goes when the time passes it), at most `LIMIT` for a host. A host with no time left is left out.
fn read(dir: &Path, now: i64) -> Vec<(String, Vec<i64>)> {
    let Ok(bytes) = read_regular(&dir.join(FAILED), MAX_FILE, None) else {
        return Vec::new();
    };
    let mut found: Vec<(String, Vec<i64>)> = String::from_utf8_lossy(&bytes)
        .lines()
        .filter_map(|line| {
            let mut words = line.split(' ');
            let host = words.next().filter(|host| {
                !host.is_empty()
                    && host.len() <= MAX_HOST
                    && host
                        .bytes()
                        .all(|b| b.is_ascii_graphic() && !b.is_ascii_uppercase())
            })?;
            let mut times = words
                .map(|word| word.parse::<i64>().ok())
                .collect::<Option<Vec<i64>>>()?;
            times.retain(|time| now.checked_sub(*time).is_none_or(|passed| passed < WINDOW));
            let extra = times.len().saturating_sub(LIMIT);
            times.drain(..extra);
            (!times.is_empty()).then(|| (host.to_owned(), times))
        })
        .collect();
    found.truncate(MOST);
    found
}

/// The lock of a run, taken when it is first needed (see the head of this file).
#[derive(Default)]
pub struct Held {
    guard: Option<Guard>,
    /// The lock was refused, and what it said: the run does not ask again.
    refused: Option<Refused>,
    /// How long to wait for the lock: none, do not wait.
    wait: Option<Duration>,
}

impl Held {
    /// A run that waits for the lock `wait` long when another holds it (none: it does not wait).
    pub fn new(wait: Option<Duration>) -> Held {
        Held {
            guard: None,
            refused: None,
            wait,
        }
    }

    /// Takes the lock for `dir` if the run does not hold it yet, waiting as the run may. A refusal is kept: the run does
    /// not try again for another certificate.
    pub async fn take(&mut self, dir: &Path) -> Result<(), Refused> {
        if self.guard.is_some() {
            return Ok(());
        }
        if let Some(refused) = self.refused {
            return Err(refused);
        }
        let by = self.wait.and_then(|wait| Instant::now().checked_add(wait));
        loop {
            match Guard::take(dir) {
                Ok(guard) => {
                    self.guard = Some(guard);
                    return Ok(());
                }
                Err(Refused::Held) if by.is_some_and(|by| Instant::now() < by) => {
                    sleep(EVERY).await
                }
                Err(refused) => {
                    self.refused = Some(refused);
                    return Err(refused);
                }
            }
        }
    }

    /// The lock, if the run holds it.
    pub fn guard(&self) -> Option<&Guard> {
        self.guard.as_ref()
    }
}

#[cfg(test)]
mod tests;
