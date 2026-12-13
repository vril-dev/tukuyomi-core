//! The commands `reputation import` and `reputation fetch`: put a list of addresses to turn away into the reputation
//! store and choose it.
//!
//! ```text
//! tukuyomi-proxy reputation import <config> <file>
//! tukuyomi-proxy reputation fetch <config>
//! ```
//!
//! The configuration is the main file of the proxy, as an absolute clean path, and it has `reputation_store`; for
//! `fetch` it has the `feed` of it as well. `import` takes a list from a file, a path as the operator writes it, from
//! the working directory: a regular file (a link is not followed) of at most 8 MiB. `fetch` takes the list from the
//! one HTTPS address that the file of the URL of the `feed` holds, with the authorities of its file of authorities (see
//! `run::delivery`): it takes no other address and follows no redirect, and the list is the body of a 200 that was read
//! to its end, of at most 8 MiB. Both read the main file alone (the version of the managed store is not opened), take
//! the lock of the directory of `reputation_store` and look at what is in it (see `store`) before they read or fetch
//! the list, then check it whole as the proxy reads it (see `table`) and write it into the directory in the order of
//! `store`, so that when the command ends with 0 the list is the chosen one on the disk: it is chosen at once, there is
//! no other step. A proxy that is running takes it within a second or so; the command asks none and does not wait for
//! one. They do not make the directory. A list that is the same as the chosen one is put in again, which checks it
//! again and sets the time that its age is counted from.
//!
//! `fetch` takes the chosen list too, once it has the lock, and it makes no connection when the chosen list cannot be
//! read (a store with a list and no record of the choice included): the list in use is not given up for one that cannot
//! be compared with it. A list that it fetched is chosen only if it is near the one in use (`Counts::replaces`: for the
//! ranges and for the addresses of each family, more than half and less than twice of it); `import` has no such
//! limit, and is the way to put in a list that is far from the one in use. With nothing chosen yet the first list that
//! is whole is chosen. It tries once and does not try again: the next try is the next run of the command, which is the
//! work of a timer. It does not wait for the proxy, and the proxy need not run.
//!
//! The result goes to the standard output, in two lines: the SHA-256 of the list and `created`, `existing` (it was in
//! the store already and was right) or `repaired` (it was there and was not right), and the counts of what the list
//! held (`entries`, those that are `blocked` and `allowed` lines, the entries `special` that are in the special-purpose
//! addresses and were set aside, the `ipv4_ranges` and `ipv6_ranges` of the table, and the `ipv4_addresses` and
//! `ipv6_addresses` that they hold). Everything else goes to the standard error, a line each, starting with the name
//! of the command; a path that came from the arguments is written with every byte outside 0x20 to 0x7e as `\xNN`. What
//! `fetch` says of a failure to fetch is a fixed sentence or the kind of the failure and, for an answer that was not a
//! 200, its status: nothing of the URL, the name, the address or the answer.
//!
//! No command runs as root: when any user id of the process is 0, the command writes a `host check refused` line and
//! ends before it reads the configuration. The exit code is 0 for success (the list is chosen; the proxy is not asked
//! to take it), 1 for any other end (a refused store, a list that cannot be read, fetched or is refused, one that is
//! too far from the one in use, a store that is in use, a process that runs as root) and 2 for a wrong argument or a
//! refused configuration, one without `reputation_store` (and, for `fetch`, without its `feed`) included.

use std::ffi::OsString;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::store::Placed;
use super::{ListError, MAX_BYTES, Selection, Store};
use crate::config::{self, Feed};
use crate::log::{Log, escaped};
use crate::rules::bundle::hex;
use crate::rules::file_store::read_regular;
use crate::run::delivery;
use crate::run::host;

const USAGE: [&str; 2] = [
    "usage: tukuyomi-proxy reputation import <config> <file> (the list is chosen as soon as it is in the store)",
    "       tukuyomi-proxy reputation fetch <config> (the list is chosen as soon as it is fetched whole and checked)",
];

/// How the command ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Done,
    Failed,
    Usage,
}

/// What `args` name.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Import { config: PathBuf, file: PathBuf },
    Fetch { config: PathBuf },
}

/// The command that puts the list in.
#[derive(Clone, Copy)]
enum How<'a> {
    Import(&'a Path),
    Fetch,
}

/// Where the list comes from: the file that `import` is given, or the feed of the configuration.
enum Source<'a> {
    File(&'a Path),
    Feed(&'a Feed),
}

impl How<'_> {
    /// The head of the lines of the command.
    fn name(self) -> &'static str {
        match self {
            How::Import(_) => "reputation import",
            How::Fetch => "reputation fetch",
        }
    }
}

/// Runs the command that `args` (what follows `reputation`) name. The results go to `out`, the other lines to `log`.
pub fn run(args: &[OsString], out: &mut dyn Write, log: &Log) -> Exit {
    match parse(args) {
        Err(why) => {
            log.line(&format!("reputation: {why}"));
            for line in USAGE {
                log.line(line);
            }
            Exit::Usage
        }
        Ok(Command::Import { config, file }) => put_in(&config, How::Import(&file), out, log),
        Ok(Command::Fetch { config }) => put_in(&config, How::Fetch, out, log),
    }
}

/// The command and its arguments.
fn parse(args: &[OsString]) -> Result<Command, &'static str> {
    let (name, rest) = args.split_first().ok_or("a command is missing")?;
    let unclean = "the configuration file is not an absolute clean path";
    if name == "import" {
        match rest {
            [config, _] if !config::clean_abs(Path::new(config)) => Err(unclean),
            [config, file] => Ok(Command::Import {
                config: PathBuf::from(config),
                file: PathBuf::from(file),
            }),
            _ => Err("import takes the configuration file and one list"),
        }
    } else if name == "fetch" {
        match rest {
            [config] if !config::clean_abs(Path::new(config)) => Err(unclean),
            [config] => Ok(Command::Fetch {
                config: PathBuf::from(config),
            }),
            _ => Err("fetch takes one argument, the configuration file"),
        }
    } else {
        Err("unknown command")
    }
}

/// A result line. A write that fails does not change how the command ends.
fn result(out: &mut dyn Write, line: &str) {
    let _: io::Result<()> = writeln!(out, "{line}");
}

/// The line for a refusal of the store or of the list.
fn refused(how: How<'_>, log: &Log, error: ListError) -> Exit {
    log.line(&format!("{}: {error}", how.name()));
    Exit::Failed
}

/// The list in the file `file`, as `import` takes it.
fn read_list(file: &Path, how: How<'_>, log: &Log) -> Option<Vec<u8>> {
    let limit = u64::try_from(MAX_BYTES).unwrap_or(u64::MAX);
    match read_regular(file, limit, None) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            let why = match e.kind() {
                io::ErrorKind::NotFound => "the list does not exist",
                io::ErrorKind::InvalidData => "the list is not a regular file or is over 8 MiB",
                _ => "the list cannot be read",
            };
            log.line(&format!(
                "{}: {why}: \"{}\"",
                how.name(),
                escaped(file.as_os_str().as_bytes())
            ));
            None
        }
    }
}

fn put_in(config: &Path, how: How<'_>, out: &mut dyn Write, log: &Log) -> Exit {
    let name = how.name();
    if let Err(text) = host::not_root() {
        log.line(&format!("{name}: host check refused: {text}"));
        return Exit::Failed;
    }
    let main = match config::load_main(config) {
        Ok(main) => main,
        Err(e) => {
            log.line(&format!("{name}: configuration refused: {}", e.0));
            return Exit::Usage;
        }
    };
    let Some(settings) = &main.reputation_store else {
        log.line(&format!(
            "{name}: configuration refused: there is no reputation_store object"
        ));
        return Exit::Usage;
    };
    let source = match (how, &settings.feed) {
        (How::Import(file), _) => Source::File(file),
        (How::Fetch, Some(feed)) => Source::Feed(feed),
        (How::Fetch, None) => {
            log.line(&format!(
                "{name}: configuration refused: there is no reputation_store feed object"
            ));
            return Exit::Usage;
        }
    };
    let store = match Store::open(&settings.dir) {
        Ok(store) => store,
        Err(e) => return refused(how, log, e),
    };
    // The lock and the look at the directory come before the list is read or fetched: a command that finds the store in
    // use or not as it is to be reads and fetches nothing.
    let writer = match store.writer() {
        Ok(writer) => writer,
        Err(e) => return refused(how, log, e),
    };
    let (bytes, previous) = match source {
        Source::File(file) => match read_list(file, how, log) {
            Some(bytes) => (bytes, None),
            None => return Exit::Failed,
        },
        Source::Feed(feed) => {
            // The list in use is read under the lock, so that it is the one that this list replaces; one that cannot be
            // read stops the command before any connection is made. Its table is let go: the counts are kept.
            let previous = match store.attempt() {
                Ok(Selection::Chosen(chosen)) => Some(chosen.counts),
                Ok(Selection::Unchosen) => None,
                Err(e) => return refused(how, log, e),
            };
            match delivery::fetch(&main, feed, MAX_BYTES) {
                Ok(bytes) => (bytes, previous),
                Err(e) => {
                    log.line(&format!("{name}: {e}"));
                    return Exit::Failed;
                }
            }
        }
    };
    let imported = writer.import(&bytes, previous.as_ref());
    // The lock goes back before the result is written: a standard output that does not take the lines (a pipe that is
    // full and not read) holds no lock of the store, and the 30 seconds of a fetch are long over.
    drop(writer);
    match imported {
        Ok(done) => {
            let placed = match done.placed {
                Placed::Created => "created",
                Placed::Existing => "existing",
                Placed::Repaired => "repaired, the stored copy was broken",
            };
            let counts = done.counts;
            result(out, &format!("{} {placed}", hex(&done.sha256)));
            result(
                out,
                &format!(
                    "entries {} blocked {} allowed {} special {} ipv4_ranges {} ipv6_ranges {} ipv4_addresses {} ipv6_addresses {}",
                    counts.entries,
                    counts.blocked,
                    counts.allowed,
                    counts.special,
                    counts.v4_ranges,
                    counts.v6_ranges,
                    counts.v4_addresses,
                    counts.v6_addresses
                ),
            );
            Exit::Done
        }
        Err(e) => refused(how, log, e),
    }
}

#[cfg(test)]
mod tests;
