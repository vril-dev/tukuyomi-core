//! `rules import`: the options, and the making of the bundle, its trial and its commit.
//!
//! A new generation is made from the files that the options name (`collect`). With `--base <fingerprint>` the bundle
//! is made from a generation of the store instead (`derive`): with `--crs` it is an upgrade of its CRS to the one of
//! the directory, which may turn files of it off with `--crs-off`; without `--crs` it is an edit, where `--put
//! <path>=<file>` puts the content of a file as `rules/<name>` (or replaces `crs/crs-setup.conf`), `--remove <path>`
//! takes a rule file out, `--load <path>` (once for each file, in order) gives the order in which the files are
//! loaded (left out: the order of the base without the files that are removed), `--routes <file>` replaces the
//! routes (the file may hold `[]`, which leaves none) and `--detect-only` or `--block` sets the mode (left out: the
//! one of the base). The engine is the one of `--engine`, or the one of the base, or, for a new generation, the
//! default engine of the configuration. `--block` is also taken for a new generation, where it says what is the case
//! without it.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::runtime::Builder;
use tokio::signal::unix::{SignalKind, signal};
use tukuyomi_kernel::Engine;

use super::{Command, Exit, Terminal, fingerprint, open_store, report};
use crate::config::MainFile;
use crate::log::escaped;
use crate::rules::bundle::{Fingerprint, MAX_FILES, Mode};
use crate::rules::collect::{self, CollectError, Inputs, read_input};
use crate::rules::derive::{self, Change, Derived, Edit, Upgrade};
use crate::rules::store::{Committed, RuleStore, Staged};
use crate::rules::trial::{self, Finish, Limits};
use crate::run::host;

/// What `--base` and the options that go with it name.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Base {
    pub(super) fingerprint: Fingerprint,
    /// The files to put: the path in the bundle and the file that holds the content.
    pub(super) put: Vec<(String, PathBuf)>,
    pub(super) remove: Vec<String>,
    /// The whole order in which the files are loaded; `None` when no `--load` is given.
    pub(super) load: Option<Vec<String>>,
    /// The mode that `--detect-only` or `--block` names.
    pub(super) mode: Option<Mode>,
}

/// The path of a bundle and the file after the first `=` of `--put`, which no path of a bundle holds.
fn put_of(value: &OsString) -> Result<(String, PathBuf), &'static str> {
    const FORM: &str = "--put is not of the form <path>=<file>";
    let bytes = value.as_bytes();
    let at = bytes.iter().position(|&b| b == b'=').ok_or(FORM)?;
    let (path, file) = (&bytes[..at], &bytes[at + 1..]);
    if path.is_empty() || file.is_empty() {
        return Err(FORM);
    }
    let path = String::from_utf8_lossy(path).into_owned();
    Ok((path, PathBuf::from(OsString::from_vec(file.to_vec()))))
}

pub(super) fn parse_import(config: PathBuf, rest: &[OsString]) -> Result<Command, &'static str> {
    let mut inputs = Inputs::default();
    let mut accept_block = false;
    let mut engine = None;
    let mut mode = None;
    let mut base = None;
    let (mut put, mut remove, mut load) = (Vec::new(), Vec::new(), Vec::new());
    let mut args = rest.iter();
    while let Some(arg) = args.next() {
        if arg == "--accept-block" {
            accept_block = true;
            continue;
        }
        if arg == "--detect-only" || arg == "--block" {
            let named = if arg == "--block" {
                Mode::Block
            } else {
                Mode::Detect
            };
            if mode.replace(named).is_some_and(|before| before != named) {
                return Err("--block and --detect-only are both given");
            }
            continue;
        }
        // The value of an option is the next argument, which is not another option.
        let value = args
            .next()
            .filter(|value| !value.as_bytes().starts_with(b"--"))
            .ok_or("an option needs a value that does not start with --")?;
        if arg == "--crs" {
            if inputs.crs.replace(PathBuf::from(value)).is_some() {
                return Err("--crs is given twice");
            }
        } else if arg == "--crs-off" {
            inputs.crs_off.push(value.clone());
        } else if arg == "--rules" {
            inputs.rules.push(PathBuf::from(value));
        } else if arg == "--data" {
            inputs.data.push(PathBuf::from(value));
        } else if arg == "--rules-before" {
            inputs.rules_before.push(PathBuf::from(value));
        } else if arg == "--routes" {
            if inputs.routes.replace(PathBuf::from(value)).is_some() {
                return Err("--routes is given twice");
            }
        } else if arg == "--engine" {
            let named = value
                .to_str()
                .and_then(Engine::parse)
                .ok_or("--engine is not the name of an engine (coraza or modsecurity)")?;
            if engine.replace(named).is_some() {
                return Err("--engine is given twice");
            }
        } else if arg == "--base" {
            if base.replace(fingerprint(value)?).is_some() {
                return Err("--base is given twice");
            }
        } else if arg == "--put" {
            put.push(put_of(value)?);
        } else if arg == "--remove" {
            remove.push(value.to_string_lossy().into_owned());
        } else if arg == "--load" {
            load.push(value.to_string_lossy().into_owned());
        } else {
            return Err("unknown option");
        }
    }
    if inputs.crs.is_none() && !inputs.crs_off.is_empty() {
        return Err("--crs-off needs --crs");
    }
    let changes = !put.is_empty() || !remove.is_empty() || !load.is_empty();
    let files = !inputs.rules.is_empty() || !inputs.data.is_empty();
    match base {
        None if changes => return Err("--put, --remove and --load need --base"),
        None if inputs.crs.is_none() && !inputs.rules_before.is_empty() => {
            return Err("--rules-before needs --crs");
        }
        Some(_) if files || !inputs.rules_before.is_empty() => {
            return Err("--rules, --data and --rules-before cannot be given with --base");
        }
        Some(_)
            if inputs.crs.is_some() && (changes || inputs.routes.is_some() || mode.is_some()) =>
        {
            return Err(
                "a CRS upgrade (--base with --crs) takes no --put, --remove, --load, --routes or --detect-only",
            );
        }
        _ => {}
    }
    inputs.mode = mode.unwrap_or_default();
    Ok(Command::Import {
        config,
        inputs,
        engine,
        accept_block,
        base: base.map(|fingerprint| {
            Box::new(Base {
                fingerprint,
                put,
                remove,
                load: (!load.is_empty()).then_some(load),
                mode,
            })
        }),
    })
}

/// `: "<escaped subject>"`, or nothing.
fn subject_of(subject: &Option<OsString>) -> String {
    subject.as_ref().map_or_else(String::new, |subject| {
        format!(": \"{}\"", escaped(subject.as_bytes()))
    })
}

/// The line that says why the input was refused.
fn refused(term: &mut Terminal, CollectError { reason, subject }: CollectError) -> Exit {
    term.note(&format!("rules import: {reason}{}", subject_of(&subject)));
    Exit::Failed
}

/// The bundle that `base` and its options make, with the engine that `engine` or the base gives, which the
/// configuration must have an inspector for. The store is only read.
fn derived(
    loaded: &MainFile,
    store: &dyn RuleStore,
    engine: Option<Engine>,
    inputs: Inputs,
    base: Base,
    term: &mut Terminal,
) -> Result<Derived, Exit> {
    let failed = |term: &mut Terminal, e: derive::Error| match e {
        derive::Error::NotFound => {
            term.note("rules import: the base generation is not in the store");
            Exit::Failed
        }
        derive::Error::Store(e) => {
            term.note(&format!("rules import: {}", e.0));
            Exit::Failed
        }
        derive::Error::Refused(e) => refused(term, e),
    };
    // Before any file is read: the same limit as the one of a request (`put`, `remove` and `load` each).
    if [
        base.put.len(),
        base.remove.len(),
        base.load.as_ref().map_or(0, Vec::len),
    ]
    .iter()
    .any(|&count| count > MAX_FILES)
    {
        return Err(refused(
            term,
            CollectError {
                reason: derive::TOO_MANY_CHANGES,
                subject: None,
            },
        ));
    }
    let manifest = derive::base(store, base.fingerprint).map_err(|e| failed(term, e))?;
    let engine = engine.unwrap_or_else(|| manifest.engine());
    if let Err(e) = loaded.kernel.check_engine(engine) {
        term.note(&format!("rules import: configuration refused: {}", e.0));
        return Err(Exit::Usage);
    }
    let change = match inputs.crs {
        Some(crs) => Change::Upgrade(Upgrade {
            crs,
            crs_off: inputs.crs_off,
        }),
        None => {
            let mut put = Vec::new();
            for (path, file) in &base.put {
                put.push((
                    path.clone(),
                    read_input(file).map_err(|e| refused(term, e))?,
                ));
            }
            let routes = inputs
                .routes
                .as_deref()
                .map(read_input)
                .transpose()
                .map_err(|e| refused(term, e))?;
            let edit = Edit::new(put, base.remove, base.load, routes, base.mode)
                .map_err(|e| refused(term, e))?;
            Change::Edit(edit)
        }
    };
    let request = derive::Request {
        base: base.fingerprint,
        engine: Some(engine),
        change,
    };
    derive::derive(store, request, &manifest).map_err(|e| failed(term, e))
}

pub(super) fn import(
    config: &Path,
    mut inputs: Inputs,
    engine: Option<Engine>,
    accept_block: bool,
    base: Option<Box<Base>>,
    term: &mut Terminal,
) -> Exit {
    const NAME: &str = "rules import";
    // The kernel requires this of its host process, as the proxy checks it before it starts.
    if let Err(text) = host::check() {
        term.note(&format!("{NAME}: host check refused: {text}"));
        return Exit::Failed;
    }
    let (loaded, mut store) = match open_store(NAME, config, term) {
        Ok(opened) => opened,
        Err(exit) => return exit,
    };
    let made = match base {
        Some(base) => match derived(&loaded, store.as_ref(), engine, inputs, *base, term) {
            Ok(made) => made,
            Err(exit) => return exit,
        },
        None => {
            inputs.engine = engine.unwrap_or(loaded.kernel.default_engine());
            if let Err(e) = loaded.kernel.check_engine(inputs.engine) {
                term.note(&format!("{NAME}: configuration refused: {}", e.0));
                return Exit::Usage;
            }
            match collect::collect(&inputs) {
                Ok(bundle) => Derived {
                    bundle,
                    engine: inputs.engine,
                    mode: inputs.mode,
                    crs_setup_differs: None,
                },
                Err(e) => return refused(term, e),
            }
        }
    };
    let staged = match store.stage(&made.bundle) {
        Ok(staged) => staged,
        Err(e) => {
            term.note(&format!("{NAME}: {}", e.0));
            return Exit::Failed;
        }
    };
    if !try_staged(&loaded, &staged, accept_block, made.engine, made.mode, term) {
        if let Err(e) = store.discard() {
            term.note(&format!("{NAME}: {}", e.0));
        }
        return Exit::Failed;
    }
    match store.commit() {
        Ok(committed) => {
            let how = match committed {
                Committed::Created => "created",
                Committed::Existing => "already exists",
                Committed::Repaired => "recreated, the stored copy was broken",
            };
            term.result(&format!("{} {how}", staged.fingerprint.hex()));
            if made.crs_setup_differs == Some(true) {
                term.note(&format!(
                    "{NAME}: crs-setup.conf is the one of the base; the file in the CRS directory differs"
                ));
            }
            Exit::Done
        }
        Err(e) => {
            term.note(&format!("{NAME}: {}", e.0));
            Exit::Failed
        }
    }
}

/// Tries the staged bundle and tells how it went. True if it passed. `engine` and `mode` are those of the bundle.
fn try_staged(
    loaded: &MainFile,
    staged: &Staged,
    accept_block: bool,
    engine: Engine,
    mode: Mode,
    term: &mut Terminal,
) -> bool {
    let kernel = match loaded
        .kernel
        .for_generation(staged.dir.clone(), staged.fingerprint, engine)
    {
        Ok(kernel) => kernel,
        Err(e) => {
            term.note(&format!(
                "rules import: the kernel configuration is refused: {}",
                e.0
            ));
            return false;
        }
    };
    let limits = Limits {
        ready_wait: loaded.proxy.ready_wait,
        inspect_wait: loaded.proxy.inspect_wait,
        stop_inspect: loaded.proxy.stop_inspect,
        slice: loaded.proxy.drive_slice,
        accept_block,
        mode,
    };
    match supervised(kernel, limits) {
        Ok(finish) => {
            report(&finish, term);
            finish.passed()
        }
        Err(text) => {
            term.note(&format!("rules import: the trial could not run: {text}"));
            false
        }
    }
}

/// Runs the trial with handlers for SIGINT and SIGTERM, which stop the trial (it then ends the inspector and
/// removes its directory like every other end) instead of ending this process in the middle of it. The handlers
/// are installed before the inspector is started.
fn supervised(kernel: tukuyomi_kernel::Config, limits: Limits) -> Result<Finish, &'static str> {
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot build the runtime")?;
    let interrupt = Arc::new(AtomicBool::new(false));
    runtime.block_on(async {
        for kind in [SignalKind::interrupt(), SignalKind::terminate()] {
            let mut stream = signal(kind).map_err(|_| "cannot install the signal handlers")?;
            let flag = interrupt.clone();
            tokio::spawn(async move {
                while stream.recv().await.is_some() {
                    flag.store(true, Ordering::SeqCst);
                }
            });
        }
        let flag = interrupt.clone();
        tokio::task::spawn_blocking(move || trial::run_supervised(kernel, &limits, &flag))
            .await
            .map_err(|_| "the trial ended abnormally")?
    })
}
