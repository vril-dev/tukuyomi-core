//! The commands that change and show the rules store: `rules import`, `rules activate`, `rules deactivate`,
//! `rules remove` and `rules list`.
//!
//! ```text
//! tukuyomi-proxy rules import <config> [--crs <dir>] [--crs-off <name>]... [--rules <file>]... [--data <file>]... \
//!     [--rules-before <file>]... [--routes <file>] [--engine <name>] [--accept-block] [--detect-only | --block]
//! tukuyomi-proxy rules import <config> --base <fingerprint> [--crs <dir> [--crs-off <name>]...] \
//!     [--put <path>=<file>]... [--remove <path>]... [--load <path>]... [--routes <file>] [--engine <name>] \
//!     [--accept-block] [--detect-only | --block]
//! tukuyomi-proxy rules activate <config> <fingerprint>
//! tukuyomi-proxy rules deactivate <config> <engine>
//! tukuyomi-proxy rules remove <config> <fingerprint>
//! tukuyomi-proxy rules list <config>
//! ```
//!
//! `rules openapi` is the exception that takes no `<config>`: it reads a document and writes rule files, and touches
//! no store (see `openapi`).
//!
//! A command is a short process of its own, apart from a running proxy, which does not notice what it does. The
//! configuration is the one of the proxy, as an absolute clean path; the paths of the options are as the operator
//! writes them, from the working directory. `import` builds a bundle from the inputs (`collect`), stages it in the
//! store, tries it (`trial`: an inspector is started on it, three requests are inspected, four for the Coraza
//! engine) and makes it a generation only if the trial passes; it does not choose it. `import` makes the bundle from
//! the files that the options name, or, with `--base`, from a generation of the store (see the module `import`; a generation that the store does not
//! have is a refusal that ends the command with 1). The files of `--rules-before` are loaded after the setup file of
//! the CRS and before its rules, and need `--crs`. With `--detect-only` the bundle is a detect bundle: a request that
//! a rule matches is let through and the match is reported, and the trial passes on such a match and writes a line
//! for each; without it, or with `--block`, the bundle blocks. The bundle is for the engine that `--engine` names
//! (`coraza` or `modsecurity`), or, without `--engine`, for the default engine of the configuration
//! (`kernel.default_engine`, which is `coraza` when the file leaves it out): its rules are inspected by that engine,
//! and the import is refused, before anything is staged, when the configuration has no inspector for the engine
//! (`KernelSettings::check_engine`). With `--routes` the bundle has the routes of the file, a JSON array of
//! `{"host": "<host>", "path": "<path>", "action": "bypass"}` (`host` is optional, no other key is taken): a request
//! that a route matches is not inspected and goes on to the upstream. The routes are checked as the module `routes`
//! says, and a running proxy takes them when it switches to the generation. `activate` chooses a generation for its
//! engine (each engine has its own chosen generation, see `file_store`), which a proxy that starts later
//! uses, and a running proxy that is told to switch; it is refused, before it chooses, for a generation whose engine
//! cannot be used (the same check). `deactivate` leaves an engine with no chosen generation, so that a proxy that
//! starts later does not start the engine; it is refused while the configuration uses the engine, as the default
//! engine or as the engine of an upstream group of the main file or of the chosen managed version, and for an engine
//! that has none chosen. A proxy that runs keeps the engine it has started. `remove` deletes a generation that is not
//! chosen for any engine and that no running proxy uses. `list` shows the generations.
//!
//! The results go to the standard output, one line each, and the first word of a line is the fingerprint: `import`
//! says `created`, `already exists` or `recreated` after it, `activate` says `current`, `deactivate` says
//! `deactivated` (the generation that was chosen), `remove` says `removed`, and
//! `list` gives the time the generation was made (seconds since the epoch), its mode (`block` or `detect`, and
//! `unknown` when its manifest cannot be read), its engine (`coraza` or `modsecurity`, and `unknown` likewise),
//! `routes` and their number for a generation that has routes, and `current` for the one chosen for its engine.
//! Everything else goes to the
//! standard error, a line each, and starts with the name of the command. Whatever came from outside (an entry of a
//! directory, the line an inspector left behind) is written with every byte outside 0x20 to 0x7e as `\xNN`.
//!
//! No command runs as root: when any user id of the process is 0, the command writes a `host check refused` line and
//! ends before it reads the configuration. `import` makes the other checks that the proxy makes before it starts too,
//! because it starts an inspector (see `host`).
//!
//! The exit code is 0 for success, 1 for any other end (a refused store or input, a failed trial, a store that is in
//! use, a listed generation whose manifest cannot be read, a process that runs as root) and 2 for a wrong argument or
//! a refused configuration, an engine that cannot be used included.

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use tukuyomi_kernel::{Engine, Failure};

use self::import::{Base, import, parse_import};
use crate::config::{self, MainFile};
use crate::log::escaped;
use crate::rules::bundle::Fingerprint;
use crate::rules::collect::Inputs;
use crate::rules::store::{self, ENGINES, RuleStore, StoreError};
use crate::rules::trial::{Accepted, Failed, Finish};
use crate::run::host;

mod import;
mod openapi;

const USAGE: &str = "usage: tukuyomi-proxy rules import <config> [--crs <dir>] [--crs-off <name>]... [--rules <file>]... [--data <file>]... [--rules-before <file>]... [--routes <file>] [--engine <name>] [--accept-block] [--detect-only | --block]\n       tukuyomi-proxy rules import <config> --base <fingerprint> [--crs <dir> [--crs-off <name>]...] [--put <path>=<file>]... [--remove <path>]... [--load <path>]... [--routes <file>] [--engine <name>] [--accept-block] [--detect-only | --block]\n       tukuyomi-proxy rules activate <config> <fingerprint>\n       tukuyomi-proxy rules deactivate <config> <engine>\n       tukuyomi-proxy rules remove <config> <fingerprint>\n       tukuyomi-proxy rules list <config>\n       tukuyomi-proxy rules openapi <document> --host <host>... --prefix <path> --out <dir> [--name <name>] [--engine <name>] [--block] [--id-base <number>] [--allow-unenforced]";

/// How a command ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Done,
    Failed,
    Usage,
}

/// What the operator asked for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Import {
        config: PathBuf,
        /// What the options name. `inputs.engine` is not set here: `import` sets it, from `engine` or from the
        /// configuration, once it has read the configuration.
        inputs: Inputs,
        /// The engine that `--engine` names. Left out, it is the default engine of the configuration.
        engine: Option<Engine>,
        accept_block: bool,
        /// With `--base`: the generation to start from and the changes of its files (boxed: the variant is the
        /// largest of the enum by far otherwise).
        base: Option<Box<Base>>,
    },
    Activate {
        config: PathBuf,
        generation: Fingerprint,
    },
    Deactivate {
        config: PathBuf,
        engine: Engine,
    },
    Remove {
        config: PathBuf,
        generation: Fingerprint,
    },
    List {
        config: PathBuf,
    },
}

/// Where a command writes.
struct Terminal<'a> {
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
}

impl Terminal<'_> {
    /// A result line. A write that fails does not change how the command ends.
    fn result(&mut self, line: &str) {
        let _ = writeln!(self.out, "{line}");
    }

    fn note(&mut self, line: &str) {
        let _ = writeln!(self.err, "{line}");
    }
}

/// Runs the command that `args` (what follows `rules`) name.
pub fn run(args: &[OsString], out: &mut dyn Write, err: &mut dyn Write) -> Exit {
    let mut term = Terminal { out, err };
    if let Some((first, rest)) = args.split_first()
        && first == "openapi"
    {
        return openapi::run(rest, USAGE, &mut term);
    }
    match parse(args) {
        Err(why) => {
            term.note(&format!("rules: {why}"));
            term.note(USAGE);
            Exit::Usage
        }
        Ok(Command::Import {
            config,
            inputs,
            engine,
            accept_block,
            base,
        }) => import(&config, inputs, engine, accept_block, base, &mut term),
        Ok(Command::Activate { config, generation }) => activate(&config, generation, &mut term),
        Ok(Command::Deactivate { config, engine }) => deactivate(&config, engine, &mut term),
        Ok(Command::Remove { config, generation }) => remove(&config, generation, &mut term),
        Ok(Command::List { config }) => list(&config, &mut term),
    }
}

fn parse(args: &[OsString]) -> Result<Command, &'static str> {
    let (name, rest) = args.split_first().ok_or("a command is missing")?;
    if name != "import"
        && name != "activate"
        && name != "deactivate"
        && name != "remove"
        && name != "list"
    {
        return Err("unknown command");
    }
    let (config, rest) = rest
        .split_first()
        .ok_or("the configuration file is missing")?;
    if !config::clean_abs(Path::new(config)) {
        return Err("the configuration file is not an absolute clean path");
    }
    let config = PathBuf::from(config);
    if name == "import" {
        parse_import(config, rest)
    } else if name == "activate" {
        match rest {
            [generation] => Ok(Command::Activate {
                config,
                generation: fingerprint(generation)?,
            }),
            _ => Err("activate takes one fingerprint"),
        }
    } else if name == "deactivate" {
        match rest {
            [engine] => Ok(Command::Deactivate {
                config,
                engine: engine
                    .to_str()
                    .and_then(Engine::parse)
                    .ok_or("the engine is not the name of an engine (coraza or modsecurity)")?,
            }),
            _ => Err("deactivate takes one engine"),
        }
    } else if name == "remove" {
        match rest {
            [generation] => Ok(Command::Remove {
                config,
                generation: fingerprint(generation)?,
            }),
            _ => Err("remove takes one fingerprint"),
        }
    } else if rest.is_empty() {
        Ok(Command::List { config })
    } else {
        Err("list takes no argument after the configuration file")
    }
}

fn fingerprint(arg: &OsString) -> Result<Fingerprint, &'static str> {
    Fingerprint::from_hex(arg.as_bytes())
        .ok_or("the fingerprint is not 64 lowercase hexadecimal digits")
}

/// Refuses a process that runs as root, with a line that names `command`.
fn not_root(command: &str, term: &mut Terminal) -> Result<(), Exit> {
    host::not_root().map_err(|text| {
        term.note(&format!("{command}: host check refused: {text}"));
        Exit::Failed
    })
}

/// The configuration (the main file alone: the commands use no key of a managed version) and the store it names.
fn open_store(
    command: &str,
    config: &Path,
    term: &mut Terminal,
) -> Result<(MainFile, Box<dyn RuleStore>), Exit> {
    let loaded = config::load_main(config).map_err(|e| {
        term.note(&format!("{command}: configuration refused: {}", e.0));
        Exit::Usage
    })?;
    match store::open(&loaded.store) {
        Ok(store) => Ok((loaded, store)),
        Err(e) => {
            term.note(&format!("{command}: rules store refused: {}", e.0));
            Err(Exit::Failed)
        }
    }
}

/// What the end of a trial says, to the standard error.
fn report(finish: &Finish, term: &mut Terminal) {
    if let Ok(accepted) = &finish.result {
        for item in accepted {
            term.note(&match item {
                Accepted::Block {
                    probe,
                    phase,
                    rule_id,
                    status,
                } => format!(
                    "rules import: accepted a block: {probe}: rule {rule_id} in phase {phase}, status {status}"
                ),
                Accepted::Detected {
                    probe,
                    rule_id,
                    status,
                } => format!(
                    "rules import: detected: {probe}: rule {rule_id}, status {status}"
                ),
            });
        }
    }
    if let Err(failed) = &finish.result {
        term.note(&format!(
            "rules import: the trial failed: {}",
            describe(failed)
        ));
    }
    if let Some(detail) = &finish.detail {
        let line = detail.strip_suffix(b"\n").unwrap_or(detail);
        term.note(&format!(
            "rules import: the inspector said: \"{}\"",
            escaped(line)
        ));
    }
    if !finish.clean {
        term.note(
            "rules import: the inspector did not stop cleanly; a process or a directory may be left behind",
        );
    }
}

pub(crate) fn describe(failed: &Failed) -> String {
    match failed {
        Failed::Interrupted => "stopped by a signal".to_owned(),
        Failed::Start(Failure::Exit(code)) => {
            format!("the inspector refused to start (exit code {code})")
        }
        Failed::Start(other) => format!("the inspector could not be started ({other:?})"),
        Failed::NotReady => "the inspector was not ready in time".to_owned(),
        Failed::Refused { probe, refused } => {
            format!("{probe}: the request was refused ({refused:?})")
        }
        Failed::NoVerdict { probe } => format!("{probe}: no verdict in time"),
        Failed::Blocked {
            probe,
            phase,
            rule_id,
            status,
        } => format!("{probe}: blocked by rule {rule_id} in phase {phase}, status {status}"),
        Failed::Uninspectable { probe, reason } => {
            format!("{probe}: could not be inspected ({reason:?})")
        }
        Failed::NotStopped => "the inspector did not stop as it was asked".to_owned(),
    }
}

fn activate(config: &Path, generation: Fingerprint, term: &mut Terminal) -> Exit {
    const NAME: &str = "rules activate";
    if let Err(exit) = not_root(NAME, term) {
        return exit;
    }
    let (loaded, mut store) = match open_store(NAME, config, term) {
        Ok(opened) => opened,
        Err(exit) => return exit,
    };
    // The check comes before the store chooses: a generation whose engine cannot be used is never left as the
    // chosen one, which the next start would refuse.
    match store.engine(generation) {
        Ok(engine) => {
            if let Err(e) = loaded.kernel.check_engine(engine) {
                term.note(&format!("{NAME}: configuration refused: {}", e.0));
                return Exit::Usage;
            }
        }
        Err(e) => {
            term.note(&format!("{NAME}: {}", e.0));
            return Exit::Failed;
        }
    }
    match store.activate(generation) {
        Ok(()) => {
            term.result(&format!("{} current", generation.hex()));
            Exit::Done
        }
        Err(e) => {
            term.note(&format!("{NAME}: {}", e.0));
            Exit::Failed
        }
    }
}

fn deactivate(config: &Path, engine: Engine, term: &mut Terminal) -> Exit {
    const NAME: &str = "rules deactivate";
    if let Err(exit) = not_root(NAME, term) {
        return exit;
    }
    let (_, mut store) = match open_store(NAME, config, term) {
        Ok(opened) => opened,
        Err(exit) => return exit,
    };
    // The whole configuration, the chosen managed version included, for the engines that its groups have.
    let loaded = match config::load(config) {
        Ok(loaded) => loaded,
        Err(e) => {
            term.note(&format!("{NAME}: configuration refused: {}", e.0));
            return Exit::Usage;
        }
    };
    if loaded.kernel.default_engine() == engine
        || loaded
            .forward
            .groups
            .iter()
            .any(|group| group.engine == engine)
    {
        term.note(&format!("{NAME}: the configuration uses the engine"));
        return Exit::Failed;
    }
    match store.deactivate(engine) {
        Ok(Some(generation)) => {
            term.result(&format!("{} deactivated", generation.hex()));
            Exit::Done
        }
        Ok(None) => {
            term.note(&format!("{NAME}: no generation is chosen"));
            Exit::Failed
        }
        Err(e) => {
            term.note(&format!("{NAME}: {}", e.0));
            Exit::Failed
        }
    }
}

fn remove(config: &Path, generation: Fingerprint, term: &mut Terminal) -> Exit {
    const NAME: &str = "rules remove";
    if let Err(exit) = not_root(NAME, term) {
        return exit;
    }
    let (_, mut store) = match open_store(NAME, config, term) {
        Ok(opened) => opened,
        Err(exit) => return exit,
    };
    match store.remove(generation) {
        Ok(()) => {
            term.result(&format!("{} removed", generation.hex()));
            Exit::Done
        }
        Err(e) => {
            term.note(&format!("{NAME}: {}", e.0));
            Exit::Failed
        }
    }
}

fn list(config: &Path, term: &mut Terminal) -> Exit {
    const NAME: &str = "rules list";
    if let Err(exit) = not_root(NAME, term) {
        return exit;
    }
    let (_, store) = match open_store(NAME, config, term) {
        Ok(opened) => opened,
        Err(exit) => return exit,
    };
    let generations = match store.list() {
        Ok(generations) => generations,
        Err(e) => {
            term.note(&format!("{NAME}: {}", e.0));
            return Exit::Failed;
        }
    };
    // The generation chosen for each engine. A record that cannot be told is a fault, noted once.
    let mut chosen = Vec::new();
    let mut faults: Vec<StoreError> = Vec::new();
    for engine in ENGINES {
        match store.current(engine) {
            Ok(Some(generation)) => chosen.push(generation),
            Ok(None) => {}
            Err(e) if faults.contains(&e) => {}
            Err(e) => faults.push(e),
        }
    }
    let mut unreadable = Vec::new();
    for generation in &generations {
        let (mode, engine, routes) = match store.manifest(generation.fingerprint) {
            Ok(manifest) => (
                manifest.mode().name(),
                manifest.engine().name(),
                manifest.routes().len(),
            ),
            Err(e) => {
                unreadable.push((generation.fingerprint, e));
                ("unknown", "unknown", 0)
            }
        };
        let routes = if routes == 0 {
            String::new()
        } else {
            format!(" routes {routes}")
        };
        let mark = if chosen.contains(&generation.fingerprint) {
            " current"
        } else {
            ""
        };
        term.result(&format!(
            "{} {} {mode} {engine}{routes}{mark}",
            generation.fingerprint.hex(),
            generation.made
        ));
    }
    // The list is complete either way; a generation whose manifest cannot be read, or a choice that cannot be told,
    // ends the command with 1.
    for (fingerprint, e) in &unreadable {
        term.note(&format!("{NAME}: {}: {}", fingerprint.hex(), e.0));
    }
    let mut exit = if unreadable.is_empty() {
        Exit::Done
    } else {
        Exit::Failed
    };
    for e in &faults {
        term.note(&format!("{NAME}: {}", e.0));
        exit = Exit::Failed;
    }
    exit
}

#[cfg(test)]
mod tests;
