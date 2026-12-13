//! The place where the chosen list is kept: a directory of its own that the operator makes (see `reputation_store` in
//! `config`), which holds nothing but these files, directly.
//!
//! - `lock`: the file that the one command that writes takes a lock on, without waiting.
//! - `<sha256>.list`: a list as it was put in, whose name is the SHA-256 of its bytes (64 lowercase hexadecimal
//!   digits). It is checked again whenever it is read: the digest and the list itself.
//! - `current`: the name of the chosen list, its 64 digits and a line end, 65 bytes. The time that it was written is
//!   when the list was last put in, which is when it was last looked at here, and it is the age of the list.
//! - `list.new` and `current.new`: what a command writes before it makes it the one that is there.
//!
//! One list is kept, the chosen one: another is removed once a new one is chosen, and nothing makes the proxy go back
//! to it. The directory is a real directory of the user that the process writes files as, and has the permission 0700;
//! every file is a regular file of that user, with the permission 0600 and no other name (no link, no FIFO, no file of
//! another user). A directory that has more than 32 entries, or an entry that is not one of these names, is not a
//! store: a command that writes refuses it, and a reader refuses it when nothing is chosen yet. The commands and the
//! proxy do not make the directory.
//!
//! A command that puts a list in (`reputation import` and `reputation fetch`: `Store::writer`, then `Writer::import`)
//! takes the lock first and looks at every file of the directory (the names, the kinds, the owner, the permission and
//! the number of names) before it changes anything: one that is not as it is to be, a file of another user that the
//! directory lets it remove included, is never removed or replaced, and the command ends with nothing changed. Only the
//! content of a file may be broken: that is mended. The command then checks the list whole, and makes the files in this
//! order, each made durable before the next: it removes the lists but the chosen one and the one it is given (one list
//! is left even when the choice is lost, so that the directory never looks as if nothing was put in), writes the
//! `.list` (or leaves one that has the length and the digest of the list), replaces `current`, and removes the lists
//! but the new one. There are never more than two lists, so a command that was stopped at any step leaves the directory
//! so that the next one puts a list in, and one that was stopped after it wrote the `.list` finds it again. What is
//! chosen is what `current` says, and `current` is replaced whole, so a reader sees the old choice or the new one. If
//! the command is stopped before `current` is replaced, the old list is the chosen one, or, at the first import, no
//! list is (a `.list` that is there and a `current` that is not is a store whose record of the choice is lost, which a
//! reader refuses and a new import mends).
//!
//! The command that fetches reads the chosen list (`attempt`) once it holds the lock, before it fetches, and gives the
//! counts of that list (`Chosen::counts`) to `Writer::import`, which refuses a list that is not near them. A store whose
//! choice cannot be read is not fetched into: the list that was in use is not given up for a list that cannot be
//! compared with it. A store with nothing chosen yet has nothing to be near, and takes the first list that is whole.
//!
//! A reader (`selection`, which the start and `config check` use) reads `current` and the list that it names and checks
//! the list by its digest and its form. When that fails, a writer may have been between two of its steps, so it looks
//! once more after a short wait and says what the second look finds. The proxy that runs reads once in each look and
//! decides what a failure is by what the next look finds (see `watch`).

use std::fs::{self, Metadata, TryLockError};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime};

use super::table::{Counts, ListError, MAX_BYTES, Table};
use crate::rules::bundle::{Fingerprint, hex, sha256};
use crate::rules::file_store::{
    LockedFile, open_lock_file, open_read, read_opened, sync_dir, write_new,
};
use crate::rules::store::StoreError;
use crate::run::host;

const LOCK: &str = "lock";
const CURRENT: &str = "current";
const LIST_NEW: &str = "list.new";
const CURRENT_NEW: &str = "current.new";
/// The most entries that the directory may have.
const MAX_ENTRIES: usize = 32;
/// The length of `current`: 64 digits and a line end.
const CURRENT_LEN: u64 = 65;
/// The wait before a reader that found a writer at work looks once more.
const AGAIN: Duration = Duration::from_millis(50);

const CANNOT_READ: &str = "the reputation store cannot be read";
const NOT_DIR: &str = "the reputation store is not a real directory";
const NOT_OWNED: &str = "the reputation store is not owned by this user";
const BAD_MODE: &str = "the reputation store does not have the permission 0700";
const MANY_ENTRIES: &str = "the reputation store has more than 32 entries";
const NOT_OURS: &str = "the reputation store has a file that is not its own";
const BAD_FILE: &str =
    "a file of the reputation store is not a regular file of this user with the permission 0600";
const NO_RECORD: &str = "the reputation store has a list and no record of the one that was chosen";
const BAD_RECORD: &str = "the record of the chosen reputation list is broken";
const NO_LIST: &str = "the chosen reputation list is not in the reputation store";
const BAD_LIST: &str = "the chosen reputation list differs from its record";
const UNREADABLE: &str = "a file of the reputation store cannot be read";
const IN_USE: &str = "the reputation store is in use";
const CANNOT_LOCK: &str = "the lock of the reputation store cannot be opened";
const CANNOT_TAKE: &str = "the lock of the reputation store cannot be taken";
const CANNOT_WRITE: &str = "the reputation list cannot be written to the reputation store";
const CANNOT_CLEAN: &str = "the other lists of the reputation store cannot be removed";

fn fault(why: &'static str) -> ListError {
    ListError { why, line: None }
}

/// The reputation store, looked at: where it is and the user that its files are of.
#[derive(Debug)]
pub struct Store {
    dir: PathBuf,
    uid: u32,
}

/// What the store has chosen.
#[derive(Debug)]
pub enum Selection {
    /// Nothing has been put in.
    Unchosen,
    Chosen(Chosen),
}

/// The list that is chosen, read and checked.
#[derive(Debug)]
pub struct Chosen {
    pub sha256: [u8; 32],
    /// When the list was last put in (the time that `current` was written).
    pub checked: SystemTime,
    pub table: Table,
    /// What the list held, as `import` says it.
    pub counts: Counts,
}

/// How the list that `import` was given is in the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placed {
    /// It was not there.
    Created,
    /// It was there already, and was right.
    Existing,
    /// It was there and was not right (another length, or another digest): it was written again.
    Repaired,
}

/// What `import` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Imported {
    pub sha256: [u8; 32],
    pub placed: Placed,
    pub counts: Counts,
}

/// The record of the choice: the list that it names, and when it was written.
pub(super) struct Record {
    pub(super) sha256: [u8; 32],
    pub(super) written: SystemTime,
}

/// A store whose lock a command holds, and whose files were all looked at (see the module documentation).
#[derive(Debug)]
pub struct Writer<'a> {
    store: &'a Store,
    _lock: LockedFile,
}

impl Store {
    /// The directory `dir`, which has to be a real directory of this user with the permission 0700. The caller has
    /// checked that it is an absolute clean path (see `reputation_store` in `config`).
    pub(crate) fn open(dir: &Path) -> Result<Store, ListError> {
        let uid = host::fs_uid().map_err(fault)?;
        let meta = fs::symlink_metadata(dir).map_err(|_| fault(CANNOT_READ))?;
        if !meta.file_type().is_dir() {
            return Err(fault(NOT_DIR));
        }
        if meta.uid() != uid {
            return Err(fault(NOT_OWNED));
        }
        if meta.mode() & 0o7777 != 0o700 {
            return Err(fault(BAD_MODE));
        }
        Ok(Store {
            dir: dir.to_owned(),
            uid,
        })
    }

    /// The list that is chosen, read and checked; or that none is, when nothing has ever been put in. A reader that
    /// fails looks once more after `AGAIN`, as the reading of the position of the shipper does (see `log::ship`): a
    /// writer may have been between two of its steps. What the second look finds is what is said.
    pub(crate) fn selection(&self) -> Result<Selection, ListError> {
        self.attempt().or_else(|_| {
            thread::sleep(AGAIN);
            self.attempt()
        })
    }

    /// One reading: the record, the list that it names, whose digest and form are checked. The record is not read
    /// again after the list: if the choice moved meanwhile, the list that was read is the one that was named, checked
    /// by its digest, and the next look at the record finds the new choice.
    pub(super) fn attempt(&self) -> Result<Selection, ListError> {
        let Some(record) = self.record()? else {
            self.nothing_chosen()?;
            return Ok(Selection::Unchosen);
        };
        let (table, counts) = self.list(record.sha256)?;
        Ok(Selection::Chosen(Chosen {
            sha256: record.sha256,
            checked: record.written,
            table,
            counts,
        }))
    }

    /// The lock of the directory, without waiting, and a look at every file of it: the command that puts lists in
    /// begins here.
    pub(crate) fn writer(&self) -> Result<Writer<'_>, ListError> {
        let lock = self.lock()?;
        for (_, meta) in self.entries()? {
            self.check(&meta)?;
        }
        Ok(Writer {
            store: self,
            _lock: lock,
        })
    }

    /// The lock of the directory, without waiting; the file is made when it is not there. It is opened like every file
    /// that is read, so a link or a FIFO in its place is refused.
    fn lock(&self) -> Result<LockedFile, ListError> {
        let file = open_lock_file(
            &self.dir.join(LOCK),
            StoreError(CANNOT_LOCK),
            StoreError(BAD_FILE),
        )
        .map_err(|e| fault(e.0))?;
        self.check(&file.metadata().map_err(|_| fault(CANNOT_LOCK))?)?;
        match LockedFile::try_lock(file) {
            Ok(locked) => Ok(locked),
            Err(TryLockError::WouldBlock) => Err(fault(IN_USE)),
            Err(TryLockError::Error(_)) => Err(fault(CANNOT_TAKE)),
        }
    }

    /// `meta` is that of a regular file of this user with the permission 0600 and no other name.
    fn check(&self, meta: &Metadata) -> Result<(), ListError> {
        if meta.is_file()
            && meta.uid() == self.uid
            && meta.mode() & 0o7777 == 0o600
            && meta.nlink() == 1
        {
            Ok(())
        } else {
            Err(fault(BAD_FILE))
        }
    }

    /// The content of the file `name`, which is at most `MAX_BYTES`; none if it is not there.
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, ListError> {
        let file = match open_read(&self.dir.join(name)) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(fault(BAD_FILE)),
        };
        self.check(&file.metadata().map_err(|_| fault(UNREADABLE))?)?;
        read_opened(&file, u64::try_from(MAX_BYTES).unwrap_or(u64::MAX), None)
            .map(Some)
            .map_err(|_| fault(UNREADABLE))
    }

    /// The record of the choice without the list it names (`watch` looks at that every second): none when nothing was
    /// ever put in, which is a store with no list as well as no record.
    pub(super) fn peek(&self) -> Result<Option<Record>, ListError> {
        let record = self.record()?;
        if record.is_none() {
            self.nothing_chosen()?;
        }
        Ok(record)
    }

    /// The record of the choice, if there is one.
    fn record(&self) -> Result<Option<Record>, ListError> {
        let file = match open_read(&self.dir.join(CURRENT)) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(fault(BAD_FILE)),
        };
        let meta = file.metadata().map_err(|_| fault(UNREADABLE))?;
        self.check(&meta)?;
        if meta.len() != CURRENT_LEN {
            return Err(fault(BAD_RECORD));
        }
        let bytes = read_opened(&file, CURRENT_LEN, None).map_err(|_| fault(UNREADABLE))?;
        let sha256 = match bytes.split_last() {
            Some((b'\n', digits)) => Fingerprint::from_hex(digits).map(|name| name.bytes()),
            _ => None,
        };
        Ok(Some(Record {
            sha256: sha256.ok_or(fault(BAD_RECORD))?,
            written: meta.modified().map_err(|_| fault(UNREADABLE))?,
        }))
    }

    /// The list `sha`, read, checked against its name, and made into a table.
    fn list(&self, sha: [u8; 32]) -> Result<(Table, Counts), ListError> {
        let bytes = self.read(&list_name(&sha))?.ok_or(fault(NO_LIST))?;
        if sha256(&bytes) != sha {
            return Err(fault(BAD_LIST));
        }
        Table::parse(&bytes)
    }

    /// There is no list in the store, which has no record of a choice either: nothing was ever put in. A list that is
    /// there without the record is a store that lost it.
    fn nothing_chosen(&self) -> Result<(), ListError> {
        if self.entries()?.iter().any(|(name, _)| is_list(name)) {
            return Err(fault(NO_RECORD));
        }
        Ok(())
    }

    /// The names of the entries of the directory and what each is (not followed if it is a link), at most
    /// `MAX_ENTRIES`; a name that is none of the store's own, and one that is not a regular file, is refused.
    fn entries(&self) -> Result<Vec<(String, Metadata)>, ListError> {
        let mut found = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(|_| fault(CANNOT_READ))? {
            if found.len() == MAX_ENTRIES {
                return Err(fault(MANY_ENTRIES));
            }
            let entry = entry.map_err(|_| fault(CANNOT_READ))?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| fault(NOT_OURS))?;
            if ![LOCK, CURRENT, LIST_NEW, CURRENT_NEW].contains(&name.as_str()) && !is_list(&name) {
                return Err(fault(NOT_OURS));
            }
            let meta = fs::symlink_metadata(entry.path()).map_err(|_| fault(CANNOT_READ))?;
            if !meta.file_type().is_file() {
                return Err(fault(NOT_OURS));
            }
            found.push((name, meta));
        }
        Ok(found)
    }

    /// The names of the lists that are there, in the order of their names.
    fn lists(&self) -> Result<Vec<String>, ListError> {
        let mut lists: Vec<String> = self
            .entries()?
            .into_iter()
            .map(|(name, _)| name)
            .filter(|name| is_list(name))
            .collect();
        lists.sort_unstable();
        Ok(lists)
    }

    /// Removes what an earlier command that was stopped left to be written: `list.new` and `current.new`.
    fn tidy(&self) -> Result<(), ListError> {
        for (name, _) in self.entries()? {
            if name == LIST_NEW || name == CURRENT_NEW {
                fs::remove_file(self.dir.join(&name)).map_err(|_| fault(CANNOT_CLEAN))?;
            }
        }
        sync_dir(&self.dir).map_err(|_| fault(CANNOT_CLEAN))
    }

    /// Writes `data` as the file `new`, and makes it the file `name`, which it replaces if it is there, and the
    /// directory durable.
    fn put(&self, new: &str, name: &str, data: &[u8]) -> Result<(), ListError> {
        let cannot = |_| fault(CANNOT_WRITE);
        write_new(&self.dir.join(new), data).map_err(cannot)?;
        fs::rename(self.dir.join(new), self.dir.join(name)).map_err(cannot)?;
        sync_dir(&self.dir).map_err(cannot)
    }

    /// Removes the lists but those that `keep` names, and makes the directory durable.
    fn remove_lists_but(&self, keep: &[&str]) -> Result<(), ListError> {
        for name in self.lists()? {
            if !keep.contains(&name.as_str()) {
                fs::remove_file(self.dir.join(&name)).map_err(|_| fault(CANNOT_CLEAN))?;
            }
        }
        sync_dir(&self.dir).map_err(|_| fault(CANNOT_CLEAN))
    }

    /// The list that is kept while a new one is put in: the one that `current` names if it is there, or else the first
    /// list there is, so that a store that has lists still has one when `current` is lost or broken; none if there is
    /// no list.
    fn kept(&self) -> Result<Option<String>, ListError> {
        let named = match self.record() {
            Ok(record) => record,
            // A record that is broken is not a choice; it is mended by the one that is put in.
            Err(e) if e.why == BAD_RECORD => None,
            Err(e) => return Err(e),
        };
        let lists = self.lists()?;
        let named = named.map(|record| list_name(&record.sha256));
        Ok(named
            .filter(|name| lists.contains(name))
            .or_else(|| lists.into_iter().next()))
    }

    /// How the list `name` is in the store compared with `bytes`: none if it is not there, whether it is the same if it
    /// is. A list of another length is not read.
    fn compared(&self, name: &str, sha: [u8; 32], bytes: &[u8]) -> Result<Option<bool>, ListError> {
        let file = match open_read(&self.dir.join(name)) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(fault(BAD_FILE)),
        };
        let meta = file.metadata().map_err(|_| fault(UNREADABLE))?;
        self.check(&meta)?;
        if Some(meta.len()) != u64::try_from(bytes.len()).ok() {
            return Ok(Some(false));
        }
        let held = read_opened(&file, meta.len(), None).map_err(|_| fault(UNREADABLE))?;
        Ok(Some(sha256(&held) == sha))
    }
}

impl Writer<'_> {
    /// Puts `bytes` in as the chosen list (see the module documentation). A list that is refused changes nothing. With
    /// the counts of the list in use as `previous`, a list that is not near it (`Counts::replaces`) is refused too.
    pub(crate) fn import(
        &self,
        bytes: &[u8],
        previous: Option<&Counts>,
    ) -> Result<Imported, ListError> {
        let store = self.store;
        let (_, counts) = Table::parse(bytes)?;
        if let Some(previous) = previous {
            counts.replaces(previous)?;
        }
        let sha = sha256(bytes);
        let name = list_name(&sha);
        store.tidy()?;
        // A list that is neither the chosen one nor this one is what an earlier command was stopped before it made
        // chosen; it goes now, so there is room for the new list. One list stays as long as there is no new one, and
        // this one, if it is there already, is looked at below.
        let kept = store.kept()?;
        let kept = kept.as_deref().unwrap_or(&name);
        store.remove_lists_but(&[kept, &name])?;
        let placed = match store.compared(&name, sha, bytes)? {
            Some(true) => Placed::Existing,
            found => {
                store.put(LIST_NEW, &name, bytes)?;
                if found.is_some() {
                    Placed::Repaired
                } else {
                    Placed::Created
                }
            }
        };
        store.put(CURRENT_NEW, CURRENT, format!("{}\n", hex(&sha)).as_bytes())?;
        store.remove_lists_but(&[&name])?;
        Ok(Imported {
            sha256: sha,
            placed,
            counts,
        })
    }
}

/// The name of the list `sha`.
fn list_name(sha: &[u8; 32]) -> String {
    format!("{}.list", hex(sha))
}

/// Whether `name` is the name of a list: 64 lowercase hexadecimal digits and `.list`.
fn is_list(name: &str) -> bool {
    name.strip_suffix(".list")
        .is_some_and(|digits| Fingerprint::from_hex(digits.as_bytes()).is_some())
}

#[cfg(test)]
mod tests;
