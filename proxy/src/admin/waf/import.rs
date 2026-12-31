//! The import of a generation, `POST /api/generations`: the body of the request, the trial of the staged bundle and
//! what the answer says of the trial.
//!
//! The body is a JSON object with these keys, all of them optional and no other allowed. An import is one of three
//! kinds. A **new** generation (no `base`) is made from the files of the request: `rules`, `data` and `rules_before`
//! (arrays of `{"name", "data"}`: the name of a file as `rules import` takes it from `--rules`, `--data` and
//! `--rules-before`, one name and no path, and its content in the standard base64 with padding; the files of
//! `rules_before` are loaded before the rules of the CRS and need `crs`), `crs` (true: the CRS of the directory
//! `admin.crs_dir` is taken; the request never names a directory, and it is refused when the configuration has none)
//! and `crs_off` (the names of the files of the CRS that are not loaded).
//!
//! An **edit** (`base`, the 64 lowercase hexadecimal digits of a generation of the store, without `crs`) makes the
//! generation from the files of the base, which the store gives, and: `put` (an array of `{"path", "data"}`: a file
//! `rules/<name>` to add or replace, or `crs/crs-setup.conf` to replace, with its content as above), `remove` (the
//! paths of files `rules/<name>` to take out), `load` (the whole order in which the files are loaded; left out, it is
//! the one of the base without the files that are removed), `routes` (left out, the routes of the base; `[]`, none)
//! and `detect_only` (left out, the mode of the base). A file that is put in place of a file of the base keeps its
//! place in the order of loading, and a file that is put with a path that the base does not have is not loaded unless
//! `load` names it.
//!
//! An **upgrade** (`base` and `crs: true`, and `crs_off` for the files of the new CRS that are not loaded) takes the
//! files of `crs/rules/` from the directory `admin.crs_dir` and keeps the other files of the base and the order they
//! are loaded in; it takes none of `put`, `remove`, `load`, `routes` and `detect_only`, and the answer has
//! `crs_setup_differs`, whether the setup file of the directory is not the one of the base, which is kept (see
//! `derive`).
//!
//! `rules`, `data` and `rules_before` are for a new generation only, and `put`, `remove` and `load` for an edit
//! only. `routes` (the routes of the bundle, in the form of the file that `--routes` names) and `detect_only` (as the
//! option of `rules import`) are for a new generation and an edit. `engine` (`coraza` or `modsecurity`: the option
//! `--engine` of `rules import`; left out, it is the default engine of this process, `kernel.default_engine` as the
//! process read it when it started, which `GET /api/status` gives as `default_engine`, and for an edit or an upgrade
//! the engine of the base; it is refused with 400 before anything is staged when the engine cannot be used here) and
//! `accept_block` (as the option of `rules import`) are for any kind.
//!
//! A key that is there has a value: `routes`, `engine`, `detect_only`, `base` and `load` are refused as `null`, for a
//! `null` that was read as a key left out would keep the routes of the base when the request asked for none. The
//! limits are those of `rules import`: 128 files, 2 MiB for a file and 8 MiB for all (`collect` and `derive` check
//! them), and at most 128 entries of `put`, `remove` and `load` each; a file of the request that is over 2 MiB is
//! refused before it is decoded. A `base` that the store does not have is 404; one that it cannot read, or whose files
//! are not as its manifest says, is 409.
//!
//! The audit line of an import that is an edit or an upgrade has, besides the new generation as its target, the
//! generation it was made from and the new one as `before` and `after`. Neither the files nor their names are in it.
//!
//! The trial is the one of `rules import` (see `rules::trial`), run by the admin process with the kernel values of the
//! configuration. It is a trait, so that the tests need no inspector: `Inspector` starts one.

use std::ffi::OsString;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use tukuyomi_kernel::Engine;

use super::{Caller, Waf, Waits, invalid, not_found, refused};
use crate::acme::base64;
use crate::admin::audit::Outcome;
use crate::admin::server::{Answer, Req, json_body};
use crate::config::KernelSettings;
use crate::log::escaped;
use crate::rules::bundle::{Bundle, Fingerprint, MAX_FILE_BYTES, MAX_FILES, Mode};
use crate::rules::collect::{CRS_OFF_WITHOUT_CRS, CollectError, Upload, Uploads, collect_uploads};
use crate::rules::command::describe;
use crate::rules::derive::{self, Change, Edit, Upgrade};
use crate::rules::routes::Routes;
use crate::rules::store::{Committed, Staged};
use crate::rules::trial::{self, Accepted, Finish, Limits};
use crate::rules::tryout::{self, Case, Ran};

/// The longest base64 text of a file of 2 MiB.
const ENCODED_MAX: usize = (MAX_FILE_BYTES as usize).div_ceil(3) * 4;
/// The most bytes of what the inspector said that the answer shows.
const DETAIL_MAX: usize = 512;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    name: String,
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Put {
    pub(super) path: String,
    pub(super) data: String,
}

/// The body of the request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    #[serde(default)]
    rules: Vec<Part>,
    #[serde(default)]
    data: Vec<Part>,
    #[serde(default)]
    rules_before: Vec<Part>,
    #[serde(default)]
    crs: bool,
    #[serde(default)]
    crs_off: Vec<String>,
    #[serde(default, deserialize_with = "crate::config::present")]
    routes: Option<Value>,
    #[serde(default, deserialize_with = "crate::config::present")]
    engine: Option<String>,
    #[serde(default, deserialize_with = "crate::config::present")]
    detect_only: Option<bool>,
    #[serde(default)]
    accept_block: bool,
    #[serde(default, deserialize_with = "crate::config::present")]
    base: Option<String>,
    #[serde(default)]
    put: Vec<Put>,
    #[serde(default)]
    remove: Vec<String>,
    #[serde(default, deserialize_with = "crate::config::present")]
    load: Option<Vec<String>>,
}

/// How the bundle of an import is made.
pub enum Source {
    /// From the files of the request.
    New(Uploads),
    /// From a generation of the store.
    Derive(derive::Request),
}

/// What the body asks for.
pub struct Request {
    pub source: Source,
    /// A block of the trial is not a failure.
    pub accept_block: bool,
}

/// The content of the file `name`, from its base64 text `data`.
pub(super) fn decode(name: &str, data: &str) -> Result<Vec<u8>, CollectError> {
    let refuse = |reason: &'static str| CollectError {
        reason,
        subject: Some(OsString::from(name)),
    };
    if data.len() > ENCODED_MAX {
        return Err(refuse("an input file is over 2 MiB"));
    }
    base64::decode(data)
        .ok_or_else(|| refuse("an input file is not base64 (the standard alphabet, with padding)"))
}

/// The files of `parts`, decoded.
fn uploads(parts: Vec<Part>) -> Result<Vec<Upload>, CollectError> {
    parts
        .into_iter()
        .map(|part| {
            Ok(Upload {
                data: decode(&part.name, &part.data)?,
                name: part.name,
            })
        })
        .collect()
}

impl Body {
    /// The request that the body makes, or why it is refused. `crs_dir` is the directory that the configuration
    /// gives for the CRS, if it does, and `default_engine` is the engine of a body that names none and has no base.
    /// Everything that needs no store is checked here: the counts first, before anything is decoded.
    pub fn request(
        self,
        crs_dir: Option<&Path>,
        default_engine: Engine,
    ) -> Result<Request, CollectError> {
        let refuse = |reason: &'static str| CollectError {
            reason,
            subject: None,
        };
        let files = [&self.rules, &self.data, &self.rules_before]
            .iter()
            .fold(0usize, |sum, parts| sum.saturating_add(parts.len()));
        if files > MAX_FILES {
            return Err(refuse("the request has more than 128 files"));
        }
        if self.crs_off.len() > MAX_FILES {
            return Err(refuse(
                "the request turns off more than 128 files of the CRS",
            ));
        }
        let changes = [
            self.put.len(),
            self.remove.len(),
            self.load.as_ref().map_or(0, Vec::len),
        ];
        if changes.iter().any(|&count| count > MAX_FILES) {
            return Err(refuse(derive::TOO_MANY_CHANGES));
        }
        let base = self
            .base
            .as_deref()
            .map(|text| {
                Fingerprint::from_hex(text.as_bytes())
                    .ok_or_else(|| refuse("base is not 64 lowercase hexadecimal digits"))
            })
            .transpose()?;
        let (has_files, has_changes) = (
            files > 0,
            changes.iter().any(|&count| count > 0) || self.load.is_some(),
        );
        match base {
            None if has_changes => {
                return Err(refuse("put, remove and load need base"));
            }
            Some(_) if has_files => {
                return Err(refuse(
                    "rules, data and rules_before cannot be given with base",
                ));
            }
            _ => {}
        }
        let crs = match (self.crs, crs_dir) {
            (true, None) => {
                return Err(refuse("the CRS is asked for but admin.crs_dir is not set"));
            }
            (true, Some(dir)) => Some(dir.to_path_buf()),
            (false, _) => None,
        };
        let routes = self
            .routes
            .map(|routes| serde_json::to_vec(&routes))
            .transpose()
            .map_err(|_| refuse("the routes cannot be read"))?;
        let engine = self
            .engine
            .as_deref()
            .map(|name| {
                Engine::parse(name).ok_or_else(|| {
                    refuse("engine is not the name of an engine (coraza or modsecurity)")
                })
            })
            .transpose()?;
        let mode = self
            .detect_only
            .map(|detect| if detect { Mode::Detect } else { Mode::Block });
        let crs_off: Vec<OsString> = self.crs_off.into_iter().map(OsString::from).collect();
        let source = match (base, crs) {
            (None, crs) => Source::New(Uploads {
                crs,
                crs_off,
                rules: uploads(self.rules)?,
                data: uploads(self.data)?,
                rules_before: uploads(self.rules_before)?,
                engine: engine.unwrap_or(default_engine),
                mode: mode.unwrap_or_default(),
                routes,
            }),
            (Some(base), Some(crs)) => {
                if has_changes || routes.is_some() || mode.is_some() {
                    return Err(refuse(
                        "a CRS upgrade takes no put, remove, load, routes or detect_only",
                    ));
                }
                Source::Derive(derive::Request {
                    base,
                    engine,
                    change: Change::Upgrade(Upgrade { crs, crs_off }),
                })
            }
            (Some(base), None) => {
                if !crs_off.is_empty() {
                    return Err(refuse(CRS_OFF_WITHOUT_CRS));
                }
                let put = self
                    .put
                    .into_iter()
                    .map(|part| {
                        let data = decode(&part.path, &part.data)?;
                        Ok((part.path, data))
                    })
                    .collect::<Result<Vec<_>, CollectError>>()?;
                Source::Derive(derive::Request {
                    base,
                    engine,
                    change: Change::Edit(Edit::new(put, self.remove, self.load, routes, mode)?),
                })
            }
        };
        Ok(Request {
            source,
            accept_block: self.accept_block,
        })
    }
}

/// Runs the trial of a staged bundle. The real one starts an inspector; the tests replace it.
pub trait Trial: Send + Sync {
    /// Whether a generation of `engine` can be inspected here: the configuration has an inspector for it. A
    /// sentence: it cannot.
    fn usable(&self, engine: Engine) -> Result<(), &'static str>;

    /// Tries `staged`, a bundle with the rules of `engine` and `mode`; the trial ends early, as a failure, once `stop`
    /// is set. A sentence: the trial could not be run at all.
    fn run(
        &self,
        staged: &Staged,
        accept_block: bool,
        engine: Engine,
        mode: Mode,
        stop: &AtomicBool,
    ) -> Result<Finish, &'static str>;

    /// Runs the `cases` of a try on the bundle in `dir`, which is the generation `fingerprint` of `engine` and `mode`
    /// with the `routes` it has; the run ends early, as a failure, once `stop` is set. A sentence: the run could not be
    /// made at all.
    #[allow(clippy::too_many_arguments)]
    fn tryout(
        &self,
        dir: &Path,
        fingerprint: Fingerprint,
        engine: Engine,
        mode: Mode,
        routes: &Routes,
        cases: &[Case],
        stop: &AtomicBool,
    ) -> Result<Ran, &'static str>;
}

/// The trial with an inspector of its own, started with the kernel values of the configuration. The caller has made
/// the checks of the host that the kernel requires (`run::host::check`).
pub struct Inspector {
    kernel: KernelSettings,
    waits: Waits,
}

impl Inspector {
    pub fn new(kernel: KernelSettings, waits: Waits) -> Inspector {
        Inspector { kernel, waits }
    }
}

impl Trial for Inspector {
    fn usable(&self, engine: Engine) -> Result<(), &'static str> {
        self.kernel.check_engine(engine).map_err(|e| e.0)
    }

    fn run(
        &self,
        staged: &Staged,
        accept_block: bool,
        engine: Engine,
        mode: Mode,
        stop: &AtomicBool,
    ) -> Result<Finish, &'static str> {
        let kernel = self
            .kernel
            .for_generation(staged.dir.clone(), staged.fingerprint, engine)
            .map_err(|e| e.0)?;
        let limits = Limits {
            ready_wait: self.waits.ready,
            inspect_wait: self.waits.inspect,
            stop_inspect: self.waits.stop,
            slice: self.waits.slice,
            accept_block,
            mode,
        };
        trial::run_supervised(kernel, &limits, stop)
    }

    fn tryout(
        &self,
        dir: &Path,
        fingerprint: Fingerprint,
        engine: Engine,
        mode: Mode,
        routes: &Routes,
        cases: &[Case],
        stop: &AtomicBool,
    ) -> Result<Ran, &'static str> {
        let kernel = self
            .kernel
            .for_generation(dir.to_path_buf(), fingerprint, engine)
            .map_err(|e| e.0)?;
        let limits = Limits {
            ready_wait: self.waits.ready,
            inspect_wait: self.waits.inspect,
            stop_inspect: self.waits.stop,
            slice: self.waits.slice,
            accept_block: false,
            mode,
        };
        tryout::run_supervised(kernel, &limits, routes, stop, cases)
    }
}

fn accepted(item: &Accepted) -> Value {
    match item {
        Accepted::Block {
            probe,
            phase,
            rule_id,
            status,
        } => json!({
            "kind": "block", "probe": probe, "rule": rule_id, "phase": phase, "status": status,
        }),
        Accepted::Detected {
            probe,
            rule_id,
            status,
        } => json!({
            "kind": "detected", "probe": probe, "rule": rule_id, "status": status,
        }),
    }
}

/// The end of a trial as the answer shows it: whether it passed, what it accepted or why it failed, and the few
/// bytes the inspector said, every byte outside 0x20 to 0x7e as `\xNN`.
pub fn report(finish: &Finish) -> Value {
    let mut out = match &finish.result {
        Ok(items) if finish.clean => json!({
            "passed": true,
            "accepted": items.iter().map(accepted).collect::<Vec<_>>(),
        }),
        Ok(_) => json!({
            "passed": false,
            "failure": "the inspector did not stop cleanly; a process or a directory may be left behind",
        }),
        Err(failed) => json!({"passed": false, "failure": describe(failed)}),
    };
    if let Some(detail) = &finish.detail {
        let line = detail.strip_suffix(b"\n").unwrap_or(detail);
        out["detail"] = escaped(&line[..line.len().min(DETAIL_MAX)]).into();
    }
    out
}

/// What an import made: the bundle, the engine and the mode that its trial runs with, the generation it was made from
/// and, for an upgrade, whether its setup file is not the one of the directory of the CRS.
struct Made {
    bundle: Bundle,
    engine: Engine,
    mode: Mode,
    base: Option<Fingerprint>,
    crs_setup_differs: Option<bool>,
}

/// The answer for a bundle that is not made from its base.
pub(super) fn derive_failed(e: derive::Error) -> Answer {
    match e {
        derive::Error::NotFound => not_found(),
        derive::Error::Store(e) => refused(e),
        derive::Error::Refused(e) => invalid(e),
    }
}

impl Waf {
    /// The bundle that `source` makes, before anything is staged. An engine that cannot be used here is refused
    /// first, before the files are collected or read.
    fn make(&self, source: Source) -> Result<Made, Answer> {
        match source {
            Source::New(uploads) => {
                let (engine, mode) = (uploads.engine, uploads.mode);
                if let Err(text) = self.trial.usable(engine) {
                    return Err(Answer::error(StatusCode::BAD_REQUEST, text));
                }
                let bundle = collect_uploads(uploads).map_err(invalid)?;
                Ok(Made {
                    bundle,
                    engine,
                    mode,
                    base: None,
                    crs_setup_differs: None,
                })
            }
            Source::Derive(request) => {
                // The store is only read here; the change of it is under `changing`, further down.
                let store = self.rules()?;
                let base = request.base;
                let manifest = derive::base(store.as_ref(), base).map_err(derive_failed)?;
                if let Err(text) = self.trial.usable(request.engine(&manifest)) {
                    return Err(Answer::error(StatusCode::BAD_REQUEST, text));
                }
                let derived =
                    derive::derive(store.as_ref(), request, &manifest).map_err(derive_failed)?;
                Ok(Made {
                    bundle: derived.bundle,
                    engine: derived.engine,
                    mode: derived.mode,
                    base: Some(base),
                    crs_setup_differs: derived.crs_setup_differs,
                })
            }
        }
    }

    pub(super) fn import(&self, req: &Req, caller: &Caller<'_>) -> Answer {
        let body: Body = match json_body(req) {
            Ok(body) => body,
            Err(answer) => return answer,
        };
        let request = match body.request(self.crs_dir.as_deref(), self.default_engine) {
            Ok(request) => request,
            Err(e) => return invalid(e),
        };
        let accept_block = request.accept_block;
        let made = match self.make(request.source) {
            Ok(made) => made,
            Err(answer) => return answer,
        };
        let Made {
            bundle,
            engine,
            mode,
            base,
            crs_setup_differs,
        } = made;
        let fingerprint = bundle.fingerprint().hex();
        let _changing = match self.changing() {
            Ok(guard) => guard,
            Err(answer) => return answer,
        };
        let mut store = match self.rules() {
            Ok(store) => store,
            Err(answer) => return answer,
        };
        let base = base.map(|base| base.hex());
        let mut event = caller.event("import", Outcome::Ok).target(&fingerprint);
        if let Some(base) = &base {
            event = event.change(base, &fingerprint);
        }
        if self.audit.write(&event).is_err() {
            return Answer::unavailable();
        }
        let staged = match store.stage(&bundle) {
            Ok(staged) => staged,
            Err(e) => {
                self.note(caller, "import", Outcome::Failed, "store", &fingerprint);
                return refused(e);
            }
        };
        let finish = match self
            .trial
            .run(&staged, accept_block, engine, mode, &self.stopping)
        {
            Ok(finish) => finish,
            Err(text) => {
                let _ = store.discard();
                self.note(caller, "import", Outcome::Failed, "trial", &fingerprint);
                return Answer::error(StatusCode::INTERNAL_SERVER_ERROR, text);
            }
        };
        if !finish.passed() {
            let _ = store.discard();
            self.note(caller, "import", Outcome::Failed, "trial", &fingerprint);
            return Answer::json(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": "the trial failed", "trial": report(&finish)}),
            );
        }
        match store.commit() {
            Ok(committed) => {
                let result = match committed {
                    Committed::Created => "created",
                    Committed::Existing => "existing",
                    Committed::Repaired => "repaired",
                };
                let mut answer = json!({
                    "fingerprint": fingerprint,
                    "result": result,
                    "trial": report(&finish),
                });
                if let Some(differs) = crs_setup_differs {
                    answer["crs_setup_differs"] = differs.into();
                }
                Answer::json(StatusCode::OK, answer)
            }
            Err(e) => {
                self.note(caller, "import", Outcome::Failed, "store", &fingerprint);
                refused(e)
            }
        }
    }
}

#[cfg(test)]
mod tests;
