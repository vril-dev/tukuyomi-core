//! The command `reputation import`: puts a list of addresses to turn away into the reputation store and chooses it.
//!
//! ```text
//! tukuyomi-proxy reputation import <config> <file>
//! ```
//!
//! The configuration is the main file of the proxy, as an absolute clean path, and it has `reputation_store`; the file
//! is a path as the operator writes it, from the working directory: a regular file (a link is not followed) of at most
//! 8 MiB. The command takes the lock of the directory of `reputation_store` and looks at what is in it (see `store`),
//! reads the list, checks it whole as the proxy reads it (see `table`) and then writes it into the directory in the
//! order of `store`, so that when it ends with 0 the list is the chosen one on the disk: it is chosen at once, there is
//! no other step. A proxy that is running takes it within a second or so; the command asks none and does not wait for
//! one. It does not make the directory, and takes no other list than the one it is given: nothing is fetched. A list
//! that is the same as the chosen one is put in again, which checks it again and sets the time that its age is counted
//! from.
//!
//! The result goes to the standard output, in two lines: the SHA-256 of the list and `created`, `existing` (it was in
//! the store already and was right) or `repaired` (it was there and was not right), and the counts of what the list
//! held (`entries`, those that are `blocked` and `allowed` lines, the entries `special` that are in the special-purpose
//! addresses and were set aside, the `ipv4_ranges` and `ipv6_ranges` of the table, and the `ipv4_addresses` and
//! `ipv6_addresses` that they hold). Everything else goes to the standard error, a line each, starting with the name
//! of the command; a path that came from the arguments is written with every byte outside 0x20 to 0x7e as `\xNN`.
//!
//! No command runs as root: when any user id of the process is 0, the command writes a `host check refused` line and
//! ends before it reads the configuration. The exit code is 0 for success, 1 for any other end (a refused store, a
//! list that cannot be read or is refused, a store that is in use, a process that runs as root) and 2 for a wrong
//! argument or a refused configuration, one without `reputation_store` included.

use std::ffi::OsString;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::store::Placed;
use super::{ListError, MAX_BYTES, Store};
use crate::config;
use crate::log::{Log, escaped};
use crate::rules::bundle::hex;
use crate::rules::file_store::read_regular;
use crate::run::host;

const NAME: &str = "reputation import";
const USAGE: &str = "usage: tukuyomi-proxy reputation import <config> <file> (the list is chosen as soon as it is in the store)";

/// How the command ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Done,
    Failed,
    Usage,
}

/// Runs the command that `args` (what follows `reputation`) name. The results go to `out`, the other lines to `log`.
pub fn run(args: &[OsString], out: &mut dyn Write, log: &Log) -> Exit {
    match parse(args) {
        Err(why) => {
            log.line(&format!("reputation: {why}"));
            log.line(USAGE);
            Exit::Usage
        }
        Ok((config, file)) => import(&config, &file, out, log),
    }
}

/// The configuration and the list of `import`.
fn parse(args: &[OsString]) -> Result<(PathBuf, PathBuf), &'static str> {
    let (name, rest) = args.split_first().ok_or("a command is missing")?;
    if name != "import" {
        return Err("unknown command");
    }
    match rest {
        [config, _] if !config::clean_abs(Path::new(config)) => {
            Err("the configuration file is not an absolute clean path")
        }
        [config, file] => Ok((PathBuf::from(config), PathBuf::from(file))),
        _ => Err("import takes the configuration file and one list"),
    }
}

/// A result line. A write that fails does not change how the command ends.
fn result(out: &mut dyn Write, line: &str) {
    let _: io::Result<()> = writeln!(out, "{line}");
}

/// The line for a refusal of the store or of the list.
fn refused(log: &Log, error: ListError) -> Exit {
    log.line(&format!("{NAME}: {error}"));
    Exit::Failed
}

fn import(config: &Path, file: &Path, out: &mut dyn Write, log: &Log) -> Exit {
    if let Err(text) = host::not_root() {
        log.line(&format!("{NAME}: host check refused: {text}"));
        return Exit::Failed;
    }
    let main = match config::load_main(config) {
        Ok(main) => main,
        Err(e) => {
            log.line(&format!("{NAME}: configuration refused: {}", e.0));
            return Exit::Usage;
        }
    };
    let Some(settings) = main.reputation_store else {
        log.line(&format!(
            "{NAME}: configuration refused: there is no reputation_store object"
        ));
        return Exit::Usage;
    };
    let store = match Store::open(&settings.dir) {
        Ok(store) => store,
        Err(e) => return refused(log, e),
    };
    // The lock and the look at the directory come before the list is read: a command that finds the store in use or
    // not as it is to be reads nothing.
    let writer = match store.writer() {
        Ok(writer) => writer,
        Err(e) => return refused(log, e),
    };
    let limit = u64::try_from(MAX_BYTES).unwrap_or(u64::MAX);
    let bytes = match read_regular(file, limit, None) {
        Ok(bytes) => bytes,
        Err(e) => {
            let why = match e.kind() {
                io::ErrorKind::NotFound => "the list does not exist",
                io::ErrorKind::InvalidData => "the list is not a regular file or is over 8 MiB",
                _ => "the list cannot be read",
            };
            log.line(&format!(
                "{NAME}: {why}: \"{}\"",
                escaped(file.as_os_str().as_bytes())
            ));
            return Exit::Failed;
        }
    };
    match writer.import(&bytes) {
        Ok(done) => {
            let how = match done.placed {
                Placed::Created => "created",
                Placed::Existing => "existing",
                Placed::Repaired => "repaired, the stored copy was broken",
            };
            let counts = done.counts;
            result(out, &format!("{} {how}", hex(&done.sha256)));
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
        Err(e) => refused(log, e),
    }
}

#[cfg(test)]
mod tests;
