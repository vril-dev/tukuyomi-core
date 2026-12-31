//! `rules openapi`: the options, and the reading and writing of the files. The work is `rules::openapi`.
//!
//! ```text
//! tukuyomi-proxy rules openapi <document> --host <host>... --prefix <path> --out <dir> [--name <name>] \
//!     [--engine <name>] [--block] [--id-base <number>] [--allow-unenforced]
//! ```
//!
//! The command reads no configuration, opens no rules store and starts no inspector. It reads the document (a regular
//! file that is not a link, of at most 4 MiB) and the table of an earlier run in `<dir>` if there is one, and writes the
//! files of `rules::openapi::Output` to `<dir>`. A run takes a lock on `<dir>/openapi-<name>.lock`, so that two runs do
//! not write the same files; a second one is refused. Every file is written whole under a temporary name and then renamed
//! (the table last, so that a run that was stopped makes the same numbers when it is run again); a name that is taken by
//! something that is not a regular file (a link, a directory) is a refusal before anything is written. The standard
//! output has the paths of the files that `rules import` takes and the lines to import them; the standard error has the
//! counts and what is not checked, each line begins with `rules openapi:`.
//!
//! The exit code is 0 for success, 1 for a document, a limit, a table or a directory that is refused, for what is declared
//! and not checked when `--allow-unenforced` is not given, for a write that failed and for a process that runs as root,
//! and 2 for a wrong argument.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use tukuyomi_kernel::Engine;

use super::{Exit, Terminal, not_root};
use crate::log::escaped;
use crate::rules::file_store::{O_NOFOLLOW, O_NONBLOCK, read_regular, sync_dir, write_new};
use crate::rules::openapi::{self, MAX_DOCUMENT_BYTES, MAX_TABLE_BYTES, Options, Output};

const NAME: &str = "rules openapi";
const SHOWN: usize = 20;

struct Args {
    document: PathBuf,
    out: PathBuf,
    options: Options,
    allow_unenforced: bool,
}

fn text(value: Option<&OsString>, what: &'static str) -> Result<String, &'static str> {
    value
        .and_then(|v| v.to_str())
        .map(str::to_owned)
        .ok_or(what)
}

fn parse(args: &[OsString]) -> Result<Args, &'static str> {
    let (document, rest) = args.split_first().ok_or("the document is missing")?;
    if document.as_bytes().starts_with(b"--") {
        return Err("the document is missing");
    }
    let mut hosts = Vec::new();
    let (mut prefix, mut out, mut name, mut engine, mut id_base) = (None, None, None, None, None);
    let (mut block, mut allow_unenforced) = (false, false);
    let mut rest = rest.iter();
    while let Some(arg) = rest.next() {
        let once = |slot: &mut Option<String>,
                    value: Option<&OsString>,
                    what: &'static str|
         -> Result<(), &'static str> {
            if slot.replace(text(value, what)?).is_some() {
                return Err("an option that is given once is given twice");
            }
            Ok(())
        };
        match arg.to_str() {
            Some("--host") => hosts.push(text(rest.next(), "--host needs a host")?),
            Some("--prefix") => once(&mut prefix, rest.next(), "--prefix needs a path")?,
            Some("--out") => once(&mut out, rest.next(), "--out needs a directory")?,
            Some("--name") => once(&mut name, rest.next(), "--name needs a name")?,
            Some("--engine") => once(&mut engine, rest.next(), "--engine needs a name")?,
            Some("--id-base") => once(&mut id_base, rest.next(), "--id-base needs a number")?,
            Some("--block") => block = true,
            Some("--allow-unenforced") => allow_unenforced = true,
            _ => return Err("an option is not known"),
        }
    }
    let engine = match engine {
        None => Engine::Coraza,
        Some(name) => Engine::parse(&name)
            .ok_or("the engine is not the name of an engine (coraza or modsecurity)")?,
    };
    let id_base = match id_base {
        None => 60_000,
        // Zeros at the start do not matter (`060000`).
        Some(digits) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
            let number = digits.trim_start_matches('0');
            if number.len() > 6 {
                return Err("--id-base is not a number");
            }
            if number.is_empty() {
                0
            } else {
                number.parse().map_err(|_| "--id-base is not a number")?
            }
        }
        Some(_) => return Err("--id-base is not a number"),
    };
    Ok(Args {
        document: PathBuf::from(document),
        // Without a trailing / (or a /.): the system follows a link that is written with one, and the link is to be refused.
        out: Path::new(&out.ok_or("--out is missing")?)
            .components()
            .collect(),
        options: Options {
            hosts,
            prefix: prefix.ok_or("--prefix is missing")?,
            name: name.unwrap_or_else(|| "api".to_owned()),
            engine,
            block,
            id_base,
        },
        allow_unenforced,
    })
}

/// A word of a line that a shell reads back as the same word. A byte that is not 0x20 to 0x7e is written as `\xNN` in the
/// `$'...'` form that bash, zsh and ksh read; no byte of the line is written as it is.
fn word_of(bytes: &[u8]) -> String {
    let printable = bytes.iter().all(|b| (0x20..=0x7e).contains(b));
    if !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_./=:+@%-".contains(b))
    {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    if printable {
        return format!(
            "'{}'",
            String::from_utf8_lossy(bytes).replace('\'', "'\\''")
        );
    }
    let mut out = String::from("$'");
    for &byte in bytes {
        match byte {
            b'\\' | b'\'' => {
                out.push('\\');
                out.push(char::from(byte));
            }
            0x20..=0x7e => out.push(char::from(byte)),
            _ => out.push_str(&format!("\\x{byte:02x}")),
        }
    }
    out.push('\'');
    out
}

fn word(path: &Path) -> String {
    word_of(path.as_os_str().as_bytes())
}

/// `rules/<name>=<path>`, the argument of `--put`.
fn put(name: &str, path: &Path) -> String {
    let mut bytes = format!("rules/{name}=").into_bytes();
    bytes.extend_from_slice(path.as_os_str().as_bytes());
    word_of(&bytes)
}

pub(super) fn run(args: &[OsString], usage: &str, term: &mut Terminal) -> Exit {
    let args = match parse(args) {
        Ok(args) => args,
        Err(why) => {
            term.note(&format!("rules: {why}"));
            term.note(usage);
            return Exit::Usage;
        }
    };
    if let Some(why) = args.options.problem() {
        term.note(&format!("rules: {why}"));
        term.note(usage);
        return Exit::Usage;
    }
    if let Err(exit) = not_root(NAME, term) {
        return exit;
    }
    match work(&args, term) {
        Ok(()) => Exit::Done,
        Err(why) => {
            term.note(&format!("{NAME}: {}", escaped(why.as_bytes())));
            Exit::Failed
        }
    }
}

fn io_why(what: &str, path: &Path, e: &io::Error) -> String {
    if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return format!("{what} is a link");
    }
    match e.kind() {
        ErrorKind::NotFound => format!("{what} does not exist"),
        ErrorKind::InvalidData => {
            format!("{what} is not a regular file or is larger than its limit")
        }
        _ => format!("{what} cannot be read"),
    }
}

fn work(args: &Args, term: &mut Terminal) -> Result<(), String> {
    let out = &args.out;
    let name = &args.options.name;
    match fs::symlink_metadata(out) {
        Ok(meta) if meta.file_type().is_dir() => {}
        _ => {
            return Err(
                "the directory of --out does not exist, is a link or is not a directory".to_owned(),
            );
        }
    }
    // One run at a time in a directory for a name.
    let lock_path = out.join(format!("openapi-{name}.lock"));
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(&lock_path)
        .map_err(|_| "the lock file of the directory cannot be opened".to_owned())?;
    if !lock.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err("the lock file of the directory is not a regular file".to_owned());
    }
    if lock.try_lock().is_err() {
        return Err(format!("another run holds the lock {}", word(&lock_path)));
    }
    let document = read_regular(&args.document, MAX_DOCUMENT_BYTES as u64, None)
        .map_err(|e| io_why("the document", &args.document, &e))?;
    let table_path = out.join(format!("openapi-{name}.table.json"));
    let previous = match read_regular(&table_path, MAX_TABLE_BYTES as u64, None) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(io_why("the table of an earlier run", &table_path, &e)),
    };
    let output =
        openapi::generate(&document, &args.options, previous.as_deref()).map_err(|r| r.0)?;
    summary(&output, term);
    if output.unenforced.len() + output.unenforced_more > 0 && !args.allow_unenforced {
        for line in output.unenforced.iter().take(SHOWN) {
            term.note(&format!(
                "{NAME}: not checked: {}",
                escaped(line.as_bytes())
            ));
        }
        let all = output.unenforced.len() + output.unenforced_more;
        if all > SHOWN {
            term.note(&format!("{NAME}: and {} more", all - SHOWN));
        }
        return Err(format!(
            "the document declares {} that no rule checks, so no file of the rules was written. Change the document, or give --allow-unenforced to write the rules as they are",
            openapi::counted(all, "thing", "things")
        ));
    }
    write_all(out, &output, &lock)?;
    describe(out, &args.options, &output, term);
    drop(lock);
    Ok(())
}

fn summary(output: &Output, term: &mut Terminal) {
    let all = output.unenforced.len() + output.unenforced_more;
    term.note(&format!(
        "{NAME}: {}, {}, {}, {all} not checked",
        openapi::counted(output.operations, "operation", "operations"),
        openapi::counted(output.rules, "rule", "rules"),
        openapi::counted(output.schemas.len(), "schema file", "schema files")
    ));
    if output.json_bodies > 0 && output.schemas.is_empty() {
        term.note(&format!(
            "{NAME}: {} with a JSON body; ModSecurity does not check the content of a body",
            openapi::counted(output.json_bodies, "operation", "operations")
        ));
    }
}

static TEMPS: AtomicUsize = AtomicUsize::new(0);

/// A file written beside its place, to be renamed to it; it is removed if it is dropped before that.
struct Staged {
    temp: PathBuf,
    target: PathBuf,
    renamed: bool,
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.renamed {
            let _ = fs::remove_file(&self.temp);
        }
    }
}

fn write_all(out: &Path, output: &Output, _lock: &File) -> Result<(), String> {
    let mut files: Vec<(&str, &str)> = Vec::new();
    for (name, text) in &output.schemas {
        files.push((name, text));
    }
    files.push((&output.conf_name, &output.conf));
    files.push((&output.report_name, &output.report));
    files.push((&output.table_name, &output.table));
    // A name that something else holds is refused before anything is written.
    for (name, _) in &files {
        match fs::symlink_metadata(out.join(name)) {
            Ok(meta) if !meta.file_type().is_file() => {
                return Err(format!(
                    "{} is not a regular file; it is not replaced",
                    word(&out.join(name))
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(format!("{} cannot be looked at", word(&out.join(name)))),
        }
    }
    let pid = std::process::id();
    let mut staged = Vec::new();
    for (name, text) in &files {
        let target = out.join(name);
        let temp = out.join(format!(
            ".{name}.{pid}-{}.tmp",
            TEMPS.fetch_add(1, Ordering::Relaxed)
        ));
        write_new(&temp, text.as_bytes())
            .map_err(|_| format!("{} cannot be written", word(&target)))?;
        staged.push(Staged {
            temp,
            target,
            renamed: false,
        });
    }
    for item in &mut staged {
        fs::rename(&item.temp, &item.target).map_err(|_| {
            format!(
                "{} cannot be put in its place; some files may be the new ones and some the old: run the command again",
                word(&item.target)
            )
        })?;
        item.renamed = true;
    }
    sync_dir(out).map_err(|_| "the directory cannot be synced".to_owned())
}

fn describe(out: &Path, options: &Options, output: &Output, term: &mut Terminal) {
    let at = |name: &str| word(&out.join(name));
    let mut first = format!(
        "tukuyomi-proxy rules import <config> --crs <crs> --rules-before {}",
        at(&output.conf_name)
    );
    let mut update = format!(
        "tukuyomi-proxy rules import <config> --base <fingerprint> --put {}",
        put(&output.conf_name, &out.join(&output.conf_name))
    );
    for (name, _) in &output.schemas {
        first.push_str(&format!(" --data {}", at(name)));
        update.push_str(&format!(" --put {}", put(name, &out.join(name))));
    }
    term.result(&at(&output.conf_name));
    for (name, _) in &output.schemas {
        term.result(&at(name));
    }
    term.result("# The first time (fill in <config> and <crs>, and add the --rules, --data and other options that you use):");
    term.result(&first);
    term.result("# The next time, from the generation that has the files of the last time (fill in <config> and <fingerprint>):");
    term.result(&update);
    if !output.stale_schemas.is_empty() {
        term.result("# The files of earlier runs that these rules do not use. If the generation that you update has one of them,");
        term.result("# add its --remove to the line above (a generation that does not have the file refuses the command):");
        for name in output.stale_schemas.iter().take(SHOWN) {
            term.result(&format!("#   --remove rules/{name}"));
        }
        if output.stale_schemas.len() > SHOWN {
            term.result(&format!(
                "#   and {} more",
                output.stale_schemas.len() - SHOWN
            ));
        }
    }
    term.note(&format!(
        "{NAME}: wrote the files of {} in {} (rules {}, engine {}); the table {} and the report {} are not imported",
        options.name,
        word(out),
        if options.block { "block" } else { "detect" },
        options.engine.name(),
        output.table_name,
        output.report_name
    ));
}

#[cfg(test)]
mod tests;
