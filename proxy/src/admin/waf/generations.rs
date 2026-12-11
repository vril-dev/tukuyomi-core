//! The routes of the generations: `GET /api/generations`, `GET /api/generations/<fingerprint>`,
//! `GET /api/generations/<fingerprint>/file?index=<n>` and `DELETE /api/generations/<fingerprint>`.
//!
//! The file route gives the content of the file that is `n`th in the `files` of the manifest of the generation (the
//! first is 0, and the numbers are those of the list that `GET /api/generations/<fingerprint>` gives), as
//! `{"path", "size", "sha256", "encoding", "data"}`: `data` is the text of the file when it is UTF-8 (`utf8`), else
//! its bytes in the standard base64 with padding (`base64`). The query has the field `index` once and no other: a
//! value of 1 to 4 digits, where `0` itself is allowed and any other value has no leading `0`. The request names the
//! file by its number and not by its name, because the CRS in front of the route blocks a request whose query holds a
//! name that looks like an attack (a file of the CRS itself has such names). 404 for a path that does not name a
//! generation, a generation that the store does not have and a number that is not a file of it; 400 for a query that
//! is not as above; 500 for a generation that cannot be read or whose file is not as its manifest says. The route does
//! not `hold` the generation: a hold makes the file `using/<fingerprint>`, which a request that only reads should not
//! write, and a generation that is removed while it is read makes the read fail and never gives other bytes.

use http::StatusCode;
use serde_json::{Map, Value, json};

use super::control::Seen;
use super::history::rollback_target;
use super::records::token;
use super::{Caller, GENERATION, Waf, conflict, failed, not_found, refused};
use crate::acme::base64;
use crate::admin::audit::Outcome;
use crate::admin::server::Answer;
use crate::admin::users::password::hex;
use crate::rules::bundle::Fingerprint;
use crate::rules::store::{ENGINES, RuleStore, StoreError};

/// The generation that `path`, a path below `/api/generations/`, names.
fn fingerprint_of(path: &str) -> Option<Fingerprint> {
    Fingerprint::from_hex(path.strip_prefix(GENERATION)?.as_bytes())
}

/// The generation that `path`, a path below `/api/generations/` with `/file` after the name, names.
fn file_fingerprint_of(path: &str) -> Option<Fingerprint> {
    let name = path.strip_prefix(GENERATION)?.strip_suffix("/file")?;
    Fingerprint::from_hex(name.as_bytes())
}

/// The number that `query`, the query of the file route, names, or the sentence that says why it is refused.
fn index_of(query: &str) -> Result<usize, &'static str> {
    let mut seen: Vec<&str> = Vec::new();
    let mut index = None;
    for pair in query.split('&').filter(|_| !query.is_empty()) {
        let (key, value) = pair
            .split_once('=')
            .ok_or("a field of the query has no value")?;
        if seen.contains(&key) {
            return Err("a field of the query is given twice");
        }
        seen.push(key);
        if key != "index" {
            return Err("a field of the query is not known");
        }
        index = token(value, 4, |b| b.is_ascii_digit())
            .filter(|digits| digits == "0" || !digits.starts_with('0'))
            .and_then(|digits| digits.parse().ok());
        if index.is_none() {
            return Err("a value of the query is not of the form of its field");
        }
    }
    index.ok_or("the query has no index")
}

/// The generations that the proxy serves, one for each engine that it runs; the one of a proxy that does not report
/// its engines (an older version).
fn serving_of(proxy: &Seen) -> Vec<Fingerprint> {
    match proxy.state() {
        Some(status) => match status.engines {
            Some(engines) => engines
                .running()
                .map(|(_, state)| state.generation)
                .collect(),
            None => vec![status.generation],
        },
        None => Vec::new(),
    }
}

/// The generations chosen for the engines, which `current` of a generation is told by.
fn chosen(store: &dyn RuleStore) -> Result<Vec<Fingerprint>, StoreError> {
    let mut chosen = Vec::new();
    for engine in ENGINES {
        chosen.extend(store.current(engine)?);
    }
    Ok(chosen)
}

impl Waf {
    pub(super) fn generations(&self) -> Answer {
        let store = match self.rules() {
            Ok(store) => store,
            Err(answer) => return answer,
        };
        let (list, current) = match (store.list(), chosen(store.as_ref())) {
            (Ok(list), Ok(current)) => (list, current),
            (Err(e), _) | (_, Err(e)) => return failed(e),
        };
        let proxy = self.control.status();
        let serving = serving_of(&proxy);
        let items: Vec<Value> = list
            .iter()
            .rev()
            .map(|g| {
                let (mode, engine, routes) = store
                    .manifest(g.fingerprint)
                    .map_or(("unknown", "unknown", 0), |m| {
                        (m.mode().name(), m.engine().name(), m.routes().len())
                    });
                json!({
                    "fingerprint": g.fingerprint.hex(),
                    "made": g.made,
                    "mode": mode,
                    "engine": engine,
                    "routes": routes,
                    "current": current.contains(&g.fingerprint),
                    "serving": serving.contains(&g.fingerprint),
                })
            })
            .collect();
        Answer::json(
            StatusCode::OK,
            json!({"reachable": proxy.reachable(), "generations": items}),
        )
    }

    pub(super) fn generation(&self, path: &str) -> Answer {
        let Some(fingerprint) = fingerprint_of(path) else {
            return not_found();
        };
        let store = match self.rules() {
            Ok(store) => store,
            Err(answer) => return answer,
        };
        let (list, current) = match (store.list(), chosen(store.as_ref())) {
            (Ok(list), Ok(current)) => (list, current),
            (Err(e), _) | (_, Err(e)) => return failed(e),
        };
        let Some(entry) = list.iter().find(|g| g.fingerprint == fingerprint) else {
            return not_found();
        };
        let manifest = match store.manifest(fingerprint) {
            Ok(manifest) => manifest,
            Err(e) => return failed(e),
        };
        let serving = serving_of(&self.control.status());
        let files: Vec<Value> = manifest
            .files()
            .iter()
            .map(|f| json!({"path": f.path.as_str(), "size": f.size, "sha256": hex(&f.sha256)}))
            .collect();
        let load: Vec<&str> = manifest.load().iter().map(|path| path.as_str()).collect();
        let routes: Vec<Value> = manifest
            .routes()
            .iter()
            .map(|rule| {
                let mut route = Map::new();
                if let Some(host) = rule.host() {
                    route.insert("host".to_owned(), host.into());
                }
                route.insert("path".to_owned(), rule.path().unwrap_or_default().into());
                route.insert("action".to_owned(), "bypass".into());
                Value::Object(route)
            })
            .collect();
        Answer::json(
            StatusCode::OK,
            json!({
                "fingerprint": fingerprint.hex(),
                "made": entry.made,
                "mode": manifest.mode().name(),
                "engine": manifest.engine().name(),
                "current": current.contains(&fingerprint),
                "serving": serving.contains(&fingerprint),
                "load": load,
                "files": files,
                "routes": routes,
            }),
        )
    }

    pub(super) fn file(&self, path: &str, query: &str) -> Answer {
        let Some(fingerprint) = file_fingerprint_of(path) else {
            return not_found();
        };
        let index = match index_of(query) {
            Ok(index) => index,
            Err(words) => return Answer::error(StatusCode::BAD_REQUEST, words),
        };
        let store = match self.rules() {
            Ok(store) => store,
            Err(answer) => return answer,
        };
        match store.list() {
            Ok(list) if list.iter().any(|g| g.fingerprint == fingerprint) => {}
            Ok(_) => return not_found(),
            Err(e) => return failed(e),
        }
        let manifest = match store.manifest(fingerprint) {
            Ok(manifest) => manifest,
            Err(e) => return failed(e),
        };
        let Some(entry) = manifest.files().get(index) else {
            return not_found();
        };
        let data = match store.read(fingerprint, &entry.path) {
            Ok(data) => data,
            Err(e) => return failed(e),
        };
        let (encoding, data) = match String::from_utf8(data) {
            Ok(text) => ("utf8", text),
            Err(not_text) => ("base64", base64::standard(not_text.as_bytes())),
        };
        Answer::json(
            StatusCode::OK,
            json!({
                "path": entry.path.as_str(),
                "size": entry.size,
                "sha256": hex(&entry.sha256),
                "encoding": encoding,
                "data": data,
            }),
        )
    }

    pub(super) fn remove(&self, path: &str, caller: &Caller<'_>) -> Answer {
        let Some(generation) = fingerprint_of(path) else {
            return not_found();
        };
        let hex = generation.hex();
        let _changing = match self.changing() {
            Ok(guard) => guard,
            Err(answer) => return answer,
        };
        let mut store = match self.rules() {
            Ok(store) => store,
            Err(answer) => return answer,
        };
        match store.list() {
            Ok(list) if list.iter().any(|g| g.fingerprint == generation) => {}
            Ok(_) => return not_found(),
            Err(e) => return failed(e),
        }
        // A generation whose manifest cannot be read is chosen for no engine that can be told; the store refuses to
        // remove it if a record names it all the same.
        let engine = store.engine(generation).ok();
        let chosen = match engine.map(|engine| store.current(engine)) {
            Some(Ok(Some(current))) if current == generation => {
                self.note(caller, "remove", Outcome::Denied, "chosen", &hex);
                return conflict("the generation is the one the rules store chooses");
            }
            Some(Ok(current)) => current,
            Some(Err(e)) => return failed(e),
            None => None,
        };
        // A rollback has a target only while the history ends at the chosen generation.
        let lines = match self.lines() {
            Ok(lines) => lines,
            Err(answer) => return answer,
        };
        // The target of the rollback of the engine of the generation: a generation that the history of another engine
        // goes back to is not held by it.
        let held = engine.zip(chosen).is_some_and(|(engine, chosen)| {
            rollback_target(&lines, chosen, engine, |g| store.engine(g).ok()) == Ok(generation)
        });
        if held {
            self.note(caller, "remove", Outcome::Denied, "rollback target", &hex);
            return conflict("the generation is the target of a rollback");
        }
        if self
            .audit
            .write(&caller.event("remove", Outcome::Ok).target(&hex))
            .is_err()
        {
            return Answer::unavailable();
        }
        match store.remove(generation) {
            Ok(()) => Answer::json(StatusCode::OK, json!({"removed": hex})),
            Err(e) => {
                self.note(caller, "remove", Outcome::Failed, "store", &hex);
                refused(e)
            }
        }
    }
}
