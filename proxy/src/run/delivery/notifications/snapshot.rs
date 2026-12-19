//! The state of the notification process that the admin process shows, and the directory that it is kept in.
//!
//! `notify.state` is one line of JSON of at most 8 KiB (with the line break), of the version 1. The process writes it
//! when it starts, after each observation, when a notice settles or the number of the ones that wait changes, and when
//! it stops; it is the file of the last state and nothing is read back from it by the process: a state that was left by
//! an earlier run says nothing of this one. It is written whole into `notify.state.new`, synced, and renamed over the
//! name, and the directory is synced, so a reader finds an old file or a new one, never half of one.
//!
//! The directory has three names and no more: `lock` (the one that is held while the process runs, so that two do not
//! run on one directory), `notify.state` and `notify.state.new`. The directory has to be a real directory of mode 0700
//! owned by the user that runs the process.
//!
//! The reader (`read`) is for the admin process, which is the same user: it takes no lock, takes the directory as the
//! writer does, and a file that is a regular file of mode 0600 with one name that this user owns, of at most 8 KiB, with no
//! key that is not known, no key twice, no `null`, and only the words that are known. It is one JSON object, not an
//! array of the values. What it gives is made of those words and numbers, never of the text of the file.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::queue::WAITING_MOST;
use super::webhook::State;
use crate::config::{Object, present};
use crate::rules::file_store::{
    LockedFile, open_lock_file, open_read, read_opened, sync_dir, write_new,
};
use crate::rules::store::StoreError;
use crate::run::delivery::Fault;
use crate::run::host;

const STATE: &str = "notify.state";
const STATE_NEW: &str = "notify.state.new";
const LOCK: &str = "lock";
/// The most bytes of the file, the line break included.
const MOST: u64 = 8 * 1024;

/// How far the process is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Running,
    Stopping,
    Stopped,
}

impl Phase {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Phase::Running => "running",
            Phase::Stopping => "stopping",
            Phase::Stopped => "stopped",
        }
    }

    fn of(word: &str) -> Option<Phase> {
        [Phase::Running, Phase::Stopping, Phase::Stopped]
            .into_iter()
            .find(|phase| phase.word() == word)
    }
}

/// The words of `last_result`: the kinds of a fault, and `success`.
const RESULTS: [&str; 9] = [
    "success",
    "dns",
    "address",
    "connect",
    "tls",
    "timeout",
    "http",
    "invalid_response",
    "local",
];

/// The word of how an event ended: `None` is a delivery.
pub(super) fn result_word(fault: Option<Fault>) -> &'static str {
    fault.map_or("success", Fault::word)
}

/// What the file says, in words that are known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stored {
    pub(crate) updated_at_ms: u64,
    pub(crate) phase: Phase,
    pub(crate) status: Option<&'static str>,
    pub(crate) inspector: Option<&'static str>,
    pub(crate) refusals: Option<&'static str>,
    /// When the last event was settled, and how: both or none.
    pub(crate) last: Option<(u64, &'static str)>,
    pub(crate) waiting: u8,
    pub(crate) failed: u64,
    pub(crate) dropped: u64,
}

/// The file: one form for what is written and what is read. The keys are written in this order and the ones that are
/// not known are left out; what is read has no key that is not here, no key twice and no `null`, the order of the keys
/// and the spaces between them being of no matter.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Form {
    version: u8,
    updated_at_ms: u64,
    phase: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    status: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    inspector: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    refusals: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    last_at_ms: Option<u64>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    last_result: Option<String>,
    waiting: u8,
    failed: u64,
    dropped: u64,
}

impl Stored {
    /// The file: one line, `None` if it would be over the limit.
    pub(super) fn encode(&self) -> Option<Vec<u8>> {
        let word = |word: Option<&'static str>| word.map(str::to_owned);
        let mut bytes = serde_json::to_vec(&Form {
            version: 1,
            updated_at_ms: self.updated_at_ms,
            phase: self.phase.word().to_owned(),
            status: word(self.status),
            inspector: word(self.inspector),
            refusals: word(self.refusals),
            last_at_ms: self.last.map(|(at, _)| at),
            last_result: word(self.last.map(|(_, word)| word)),
            waiting: self.waiting,
            failed: self.failed,
            dropped: self.dropped,
        })
        .ok()?;
        bytes.push(b'\n');
        (u64::try_from(bytes.len()).ok()? <= MOST).then_some(bytes)
    }
}

/// The word in `words` that is `text`, if there is one.
fn known(text: &str, words: &[&'static str]) -> Option<&'static str> {
    words.iter().copied().find(|word| *word == text)
}

/// The words of states, as the process writes them.
fn states(of: &[State]) -> Vec<&'static str> {
    of.iter().map(|state| state.word()).collect()
}

/// The file `bytes`, if it is one that the process could have written: one line, the one form, the words that are
/// known, `waiting` at most what the queue holds, and the inspection and the refusals only with a status that is
/// normal (the process says nothing of them for any other, and a state that does is not the state of one process).
fn decode(bytes: &[u8]) -> Option<Stored> {
    let body = bytes.strip_suffix(b"\n")?;
    if body.contains(&b'\n') {
        return None;
    }
    // A JSON object only: a derived form alone would also take an array of the values in the order of the keys.
    let Object(raw): Object<Form> = serde_json::from_slice(body).ok()?;
    let optional =
        |text: &Option<String>, words: &[&'static str]| -> Result<Option<&'static str>, ()> {
            text.as_deref()
                .map(|text| known(text, words).ok_or(()))
                .transpose()
        };
    let status = optional(
        &raw.status,
        &states(&[
            State::Normal,
            State::Starting,
            State::Stopping,
            State::Unreadable,
        ]),
    )
    .ok()?;
    let inspector = optional(&raw.inspector, &states(&[State::Up, State::Down])).ok()?;
    let refusals = optional(
        &raw.refusals,
        &states(&[State::Quiet, State::Active, State::Escalated]),
    )
    .ok()?;
    let result = optional(&raw.last_result, &RESULTS).ok()?;
    let last = match (raw.last_at_ms, result) {
        (Some(at), Some(word)) => Some((at, word)),
        (None, None) => None,
        _ => return None,
    };
    let normal = status == Some(State::Normal.word());
    let said_more = inspector.is_some() || refusals.is_some();
    (raw.version == 1
        && usize::from(raw.waiting) <= WAITING_MOST
        && (normal || !said_more)
        && bytes.len() as u64 <= MOST)
        .then_some(Stored {
            updated_at_ms: raw.updated_at_ms,
            phase: Phase::of(&raw.phase)?,
            status,
            inspector,
            refusals,
            last,
            waiting: raw.waiting,
            failed: raw.failed,
            dropped: raw.dropped,
        })
}

/// The directory of the process, and the lock on it, which is held as long as this is.
pub(super) struct Dir {
    path: PathBuf,
    _lock: LockedFile,
}

/// Why the directory cannot be used.
const UNUSABLE: &str = "the notifications directory cannot be used";
const HELD: &str = "another notifications process holds the lock";

impl Dir {
    /// The directory `path` for the user `uid`, with the lock taken without waiting.
    pub(super) fn open(path: &Path, uid: u32) -> Result<Dir, &'static str> {
        place(path, uid).map_err(|()| UNUSABLE)?;
        let file = open_lock_file(&path.join(LOCK), StoreError(UNUSABLE), StoreError(UNUSABLE))
            .map_err(|e| e.0)?;
        // A file of the lock that was there already is a lock only if it is the user's and private as it is made: any
        // other could be written by another, and be held by another for good.
        let meta = file.metadata().map_err(|_| UNUSABLE)?;
        if meta.uid() != uid || meta.mode() & 0o7777 != 0o600 {
            return Err(UNUSABLE);
        }
        let locked = LockedFile::try_lock(file).map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => HELD,
            std::fs::TryLockError::Error(_) => UNUSABLE,
        })?;
        Ok(Dir {
            path: path.to_path_buf(),
            _lock: locked,
        })
    }

    /// The path of the directory.
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

/// The directory of the state for the user `uid`, as the writer and the reader both take it: a real directory (not a
/// link) of the user and of the mode 0700 exactly.
fn place(path: &Path, uid: u32) -> Result<(), ()> {
    host::private_dir(path, uid).map_err(|_| ())?;
    let meta = fs::symlink_metadata(path).map_err(|_| ())?;
    if meta.mode() & 0o7777 == 0o700 {
        Ok(())
    } else {
        Err(())
    }
}

/// Writes `bytes` as the file of the state in the directory `dir`: the half-made file of an earlier run is removed, the
/// new one is written and synced, renamed over the name, and the directory synced. What is half made is removed again
/// when the write fails.
pub(super) fn write(dir: &Path, bytes: &[u8]) -> io::Result<()> {
    let new = dir.join(STATE_NEW);
    match fs::remove_file(&new) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    write_new(&new, bytes)
        .and_then(|()| fs::rename(&new, dir.join(STATE)))
        .and_then(|()| sync_dir(dir))
        .inspect_err(|_| {
            let _ = fs::remove_file(&new);
        })
}

/// What the admin process finds in the directory `dir`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Found {
    /// There is no file.
    Missing,
    Stored(Stored),
}

/// The state in `dir`, or `Err(())` for a directory or a file that cannot be taken: not the user's, not private, a link,
/// not a regular file, over 8 KiB, or not what the process writes.
pub(crate) fn read(dir: &Path, uid: u32) -> Result<Found, ()> {
    place(dir, uid)?;
    // The process may rename a new file over the name between the open and the look at it: the file that was opened
    // has then no name any more (and is whole), and the one that has the name now is opened once more.
    for _ in 0..2 {
        let file: File = match open_read(&dir.join(STATE)) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Found::Missing),
            Err(_) => return Err(()),
        };
        let meta = file.metadata().map_err(|_| ())?;
        if meta.nlink() == 0 {
            continue;
        }
        if meta.uid() != uid || meta.mode() & 0o7777 != 0o600 || meta.nlink() != 1 {
            return Err(());
        }
        let bytes = read_opened(&file, MOST, None).map_err(|_| ())?;
        return decode(&bytes).map(Found::Stored).ok_or(());
    }
    Err(())
}

#[cfg(test)]
mod tests;
