//! The bundle that an import makes from a generation of the store, the base, and a change of its files.
//!
//! An `Edit` puts rule files into the base and takes rule files out of it, may give the whole order in which the files
//! are loaded, may replace the routes and may change the mode. Every file that the edit does not name is the file of
//! the base, as the store gives it (`RuleStore::read`, checked against the manifest): the CRS is not read from the
//! host again, so that an edit does not change the version of the CRS. A rule file is `rules/<name>` with one name and
//! no directory; the only other file that may be put is `crs/crs-setup.conf`, in place of the one of the base. A file
//! that is put in place of a file of the base keeps its place in the load order of the base. A file that is put with a
//! path that the base does not have is in the bundle and is not loaded, as a data file is, unless `load` names it. A
//! file that is taken out is also taken out of the load order, and the order of the others is the one of the base
//! unless `load` names another. A `.conf` file of the CRS is turned off by leaving it out of `load`: it stays among the
//! files, and it is turned on by naming it in `load` again. The files `crs/crs-setup.conf` and `crs/rules/*` are never
//! taken out.
//!
//! An `Upgrade` takes the `.conf` and `.data` files of `crs/rules/` from the directory of the CRS of the host and
//! keeps every other file of the base, with its place in the load order, so that the rule files of the operator, the
//! setup file of the CRS, the mode and the routes stay as they are. The files named by `crs_off` are among the files
//! and are not loaded. A file that the base had turned off is loaded again unless `crs_off` names it, because a
//! generation made with `--crs-off` does not keep the names it left out. The setup file of the host is not taken;
//! whether it is the one of the base is told.
//!
//! The order of `load` that an import makes, and that a change may give, has the form of the files of a CRS bundle:
//! `crs/crs-setup.conf` first if it is loaded, the rule files that come before the CRS, the `.conf` files of
//! `crs/rules/` in the order of their names, the rule files that come after the CRS. A rule file before the CRS acts
//! first on the request; a rule that must see what the rules of the CRS made comes after. Any other form is refused:
//! the rules of the CRS depend on their order (the first file sets up what the later ones read, and the files that
//! decide to block come last), and a bundle with them in another order would let requests through that the same
//! rules block, which the trial of an import does not see. Without a `.conf` file of the CRS in `load` the rule files
//! may be in any order.
//!
//! Everything about the change itself is checked when it is made (`Edit::new`), before the store is looked at: the
//! form of the paths, a path named twice, the order of `load`, the routes. What depends on the base is checked in
//! `derive`. The limits of a bundle and the rest of the order of `load` (a path that is not a file, a path twice) are
//! checked by `Bundle::new`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::PathBuf;

use tukuyomi_kernel::Engine;

use crate::rules::bundle::{Bundle, BundleError, BundlePath, Fingerprint, Manifest, Mode};
use crate::rules::collect::{CRS_RULES, CRS_SETUP, CollectError, last_name, read_crs};
use crate::rules::routes::Routes;
use crate::rules::store::{RuleStore, StoreError};

/// The directory of the rule files of an operator in a bundle, with the `/` after it.
const RULES: &str = "rules/";

/// Why a command or a request is refused for naming too many files to put, to remove or to load.
pub const TOO_MANY_CHANGES: &str = "the request has more than 128 entries in put, remove or load";

const PUT_PATH: &str = "a put names a path that may not be changed";
const REMOVE_PATH: &str = "a remove names a path that is not a rules/ file of the base";
const NAMED_TWICE: &str = "a path is named twice in put and remove";
const SETUP_FIRST: &str = "load does not start with crs/crs-setup.conf";
const RULES_AMONG: &str = "load has a rules/ file among the files of crs/rules/";
const CONFS_ORDER: &str = "load does not keep the files of crs/rules/ in the order of their names";
const LOAD_PATH: &str = "load names a path that may not be loaded";
const NO_CRS: &str = "the base has no CRS to upgrade";
const NOT_CRS_ORDER: &str = "the load order of the base is not the order of a CRS generation";

/// Why a bundle is not made.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The base is not in the store.
    NotFound,
    /// The store cannot give the base: its manifest or a file of it cannot be read or is not as it says.
    Store(StoreError),
    /// The change is refused.
    Refused(CollectError),
}

impl From<StoreError> for Error {
    fn from(e: StoreError) -> Error {
        Error::Store(e)
    }
}

impl From<CollectError> for Error {
    fn from(e: CollectError) -> Error {
        Error::Refused(e)
    }
}

/// The refusal `reason`, about the path `subject` if there is one.
fn refuse(reason: &'static str, subject: Option<&str>) -> CollectError {
    CollectError {
        reason,
        subject: subject.map(OsString::from),
    }
}

/// The refusal of a bundle that does not pass `Bundle::new`.
fn bundle_refused(e: BundleError) -> Error {
    Error::Refused(refuse(e.0, None))
}

/// A path of a rule file of the operator: `rules/<name>`, one name.
fn is_rule(path: &str) -> bool {
    path.strip_prefix(RULES)
        .is_some_and(|name| !name.contains('/'))
}

/// A path of a `.conf` file of the CRS: `crs/rules/<name>.conf`, one name.
fn is_conf(path: &str) -> bool {
    path.strip_prefix(CRS_RULES)
        .is_some_and(|name| name.ends_with(".conf") && !name.contains('/'))
}

/// The places of the files of a load order that has the form of a CRS bundle.
struct Frame {
    /// `crs/crs-setup.conf` is loaded, first.
    setup: bool,
    /// The rule files of the operator before the CRS: all of them when no `.conf` file of the CRS is loaded.
    before: Vec<BundlePath>,
    /// The `.conf` files of the CRS in the order of their names.
    confs: Vec<BundlePath>,
    /// The rule files of the operator after the CRS.
    after: Vec<BundlePath>,
}

/// The places of the files of `load`, or why it does not have the form.
fn frame(load: &[BundlePath]) -> Result<Frame, CollectError> {
    let mut frame = Frame {
        setup: false,
        before: Vec::new(),
        confs: Vec::new(),
        after: Vec::new(),
    };
    for (at, path) in load.iter().enumerate() {
        let text = path.as_str();
        if text == CRS_SETUP {
            if at != 0 {
                return Err(refuse(SETUP_FIRST, Some(text)));
            }
            frame.setup = true;
        } else if is_conf(text) {
            if !frame.after.is_empty() {
                return Err(refuse(RULES_AMONG, Some(text)));
            }
            if frame.confs.last().is_some_and(|last| last > path) {
                return Err(refuse(CONFS_ORDER, Some(text)));
            }
            frame.confs.push(path.clone());
        } else if is_rule(text) {
            if frame.confs.is_empty() {
                frame.before.push(path.clone());
            } else {
                frame.after.push(path.clone());
            }
        } else {
            return Err(refuse(LOAD_PATH, Some(text)));
        }
    }
    Ok(frame)
}

/// A change of the files of the base that an operator asks for.
#[derive(Debug, PartialEq, Eq)]
pub struct Edit {
    put: Vec<(BundlePath, Vec<u8>)>,
    remove: Vec<BundlePath>,
    load: Option<Vec<BundlePath>>,
    routes: Option<Routes>,
    mode: Option<Mode>,
}

impl Edit {
    /// The change that these paths and files make: the files to `put` (a rule file `rules/<name>`, or
    /// `crs/crs-setup.conf`) with their content, the rule files to `remove`, the order of `load` if it is given, the
    /// routes (the bytes of a JSON array, which may be empty) and the mode, where `None` leaves what the base has.
    /// Only what needs no base is checked: the form of the paths, that none is named twice, the form of `load` and
    /// the routes.
    pub fn new(
        put: Vec<(String, Vec<u8>)>,
        remove: Vec<String>,
        load: Option<Vec<String>>,
        routes: Option<Vec<u8>>,
        mode: Option<Mode>,
    ) -> Result<Edit, CollectError> {
        let mut named = BTreeSet::new();
        let put = put
            .into_iter()
            .map(|(path, data)| {
                let parsed = BundlePath::parse(&path)
                    .filter(|parsed| parsed.as_str() == CRS_SETUP || is_rule(parsed.as_str()))
                    .ok_or_else(|| refuse(PUT_PATH, Some(&path)))?;
                if !named.insert(parsed.clone()) {
                    return Err(refuse(NAMED_TWICE, Some(&path)));
                }
                Ok((parsed, data))
            })
            .collect::<Result<Vec<_>, CollectError>>()?;
        let remove = remove
            .into_iter()
            .map(|path| {
                let parsed = BundlePath::parse(&path)
                    .filter(|parsed| is_rule(parsed.as_str()))
                    .ok_or_else(|| refuse(REMOVE_PATH, Some(&path)))?;
                if !named.insert(parsed.clone()) {
                    return Err(refuse(NAMED_TWICE, Some(&path)));
                }
                Ok(parsed)
            })
            .collect::<Result<Vec<_>, CollectError>>()?;
        let load = load
            .map(|paths| {
                let load = paths
                    .iter()
                    .map(|path| {
                        BundlePath::parse(path).ok_or_else(|| refuse(LOAD_PATH, Some(path)))
                    })
                    .collect::<Result<Vec<_>, CollectError>>()?;
                frame(&load)?;
                Ok::<_, CollectError>(load)
            })
            .transpose()?;
        let routes = routes
            .map(|bytes| Routes::from_json_edit(&bytes).map_err(|e| refuse(e.0, Some("routes"))))
            .transpose()?;
        Ok(Edit {
            put,
            remove,
            load,
            routes,
            mode,
        })
    }
}

/// A change of the CRS of the base to the one of the directory `crs`, without the files that `crs_off` names (the
/// names of `.conf` files of it).
#[derive(Debug, PartialEq, Eq)]
pub struct Upgrade {
    pub crs: PathBuf,
    pub crs_off: Vec<OsString>,
}

/// What is changed.
#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Edit(Edit),
    Upgrade(Upgrade),
}

/// The generation to start from and the change.
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub base: Fingerprint,
    /// The engine of the bundle; `None`: the one of the base.
    pub engine: Option<Engine>,
    pub change: Change,
}

impl Request {
    /// The engine of the bundle that the request makes, given the manifest of its base.
    pub fn engine(&self, base: &Manifest) -> Engine {
        self.engine.unwrap_or_else(|| base.engine())
    }
}

/// What a request makes.
#[derive(Debug)]
pub struct Derived {
    pub bundle: Bundle,
    pub engine: Engine,
    pub mode: Mode,
    /// For an upgrade: whether `crs/crs-setup.conf` of the directory of the CRS is not the one of the base, which the
    /// bundle keeps. `None` for an edit.
    pub crs_setup_differs: Option<bool>,
}

/// The manifest of the generation `base` of `store`, if the store has it and can read its manifest.
pub fn base(store: &dyn RuleStore, base: Fingerprint) -> Result<Manifest, Error> {
    if !store.list()?.iter().any(|g| g.fingerprint == base) {
        return Err(Error::NotFound);
    }
    Ok(store.manifest(base)?)
}

/// The bundle that `request` makes from its base, whose manifest is `manifest` (see `base`).
pub fn derive(
    store: &dyn RuleStore,
    request: Request,
    manifest: &Manifest,
) -> Result<Derived, Error> {
    let engine = request.engine(manifest);
    match request.change {
        Change::Edit(edit) => apply(store, request.base, manifest, engine, edit),
        Change::Upgrade(upgrade) => renew(store, request.base, manifest, engine, upgrade),
    }
}

/// Every file of the base, from the store: a file that is not as the manifest says refuses the base.
fn read_all(
    store: &dyn RuleStore,
    base: Fingerprint,
    manifest: &Manifest,
) -> Result<BTreeMap<BundlePath, Vec<u8>>, Error> {
    manifest
        .files()
        .iter()
        .map(|entry| Ok((entry.path.clone(), store.read(base, &entry.path)?)))
        .collect()
}

/// `edit` applied to the files of the base.
fn apply(
    store: &dyn RuleStore,
    base: Fingerprint,
    manifest: &Manifest,
    engine: Engine,
    edit: Edit,
) -> Result<Derived, Error> {
    let listed = |path: &BundlePath| {
        manifest
            .files()
            .binary_search_by(|entry| entry.path.cmp(path))
            .is_ok()
    };
    if let Some(path) = edit.remove.iter().find(|path| !listed(path)) {
        return Err(refuse(REMOVE_PATH, Some(path.as_str())).into());
    }
    // The setup file of the CRS is replaced, not made: a base without a CRS has none.
    if let Some((path, _)) = edit
        .put
        .iter()
        .find(|(path, _)| path.as_str() == CRS_SETUP && !listed(path))
    {
        return Err(refuse(PUT_PATH, Some(path.as_str())).into());
    }
    let mut files = read_all(store, base, manifest)?;
    let mut load = manifest.load().to_vec();
    for path in &edit.remove {
        files.remove(path);
        load.retain(|kept| kept != path);
    }
    files.extend(edit.put);
    let load = match edit.load {
        Some(load) => load,
        None => {
            frame(&load)?;
            load
        }
    };
    let mode = edit.mode.unwrap_or_else(|| manifest.mode());
    let routes = edit.routes.unwrap_or_else(|| manifest.routes().clone());
    let bundle = Bundle::new(engine, mode, files.into_iter().collect(), load, routes)
        .map_err(bundle_refused)?;
    Ok(Derived {
        bundle,
        engine,
        mode,
        crs_setup_differs: None,
    })
}

/// The files of the base with the CRS of `upgrade`.
fn renew(
    store: &dyn RuleStore,
    base: Fingerprint,
    manifest: &Manifest,
    engine: Engine,
    upgrade: Upgrade,
) -> Result<Derived, Error> {
    let Some(setup) = manifest
        .files()
        .iter()
        .map(|entry| &entry.path)
        .find(|path| path.as_str() == CRS_SETUP)
    else {
        return Err(refuse(NO_CRS, None).into());
    };
    let order = frame(manifest.load())
        .ok()
        .filter(|order| !order.confs.is_empty())
        .ok_or_else(|| refuse(NOT_CRS_ORDER, None))?;
    // The directory is the host's: a refusal names the last part of its path.
    let crs =
        read_crs(&upgrade.crs, &upgrade.crs_off).map_err(|e| last_name(Some(&upgrade.crs), e))?;
    // The files of `crs/rules/` are the ones of the new CRS; the base is read whole all the same, for a base that is
    // not sound is not to be built on.
    let mut files = read_all(store, base, manifest)?;
    files.retain(|path, _| !path.as_str().starts_with(CRS_RULES));
    let setup_differs = crs.files.get(setup) != files.get(setup);
    let turned_off = |path: &BundlePath| {
        let name = path.as_str().strip_prefix(CRS_RULES).unwrap_or_default();
        upgrade.crs_off.iter().any(|off| off == name)
    };
    let mut load = Vec::new();
    if order.setup {
        load.push(setup.clone());
    }
    load.extend(order.before);
    load.extend(
        crs.load
            .into_iter()
            .filter(|path| is_conf(path.as_str()) && !turned_off(path)),
    );
    load.extend(order.after);
    files.extend(
        crs.files
            .into_iter()
            .filter(|(path, _)| path.as_str() != CRS_SETUP),
    );
    let (mode, routes) = (manifest.mode(), manifest.routes().clone());
    let bundle = Bundle::new(engine, mode, files.into_iter().collect(), load, routes)
        .map_err(bundle_refused)?;
    Ok(Derived {
        bundle,
        engine,
        mode,
        crs_setup_differs: Some(setup_differs),
    })
}

#[cfg(test)]
mod tests;
