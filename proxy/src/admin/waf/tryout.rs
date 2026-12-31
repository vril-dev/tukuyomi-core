//! The try of an edit, `POST /api/try`: the body of the request, and what the answer says.
//!
//! The body is a JSON object with the keys of the edit of an import (`base` and `put`, `remove`, `load`, `routes`,
//! `engine` and `detect_only`, as `import` takes them, and no other key of it) and `probe`, which says what is tried.
//! `probe` has `host`, `method` and `path` (where the edit is for: the request of the access log), `arg` (the name of
//! the argument and of the cookie that the sample attacks are put in; left out, `q`), `protocol` (`h1`, `h2` or `h3`:
//! how the request came; left out, `h1`) and `request`, which is the request that was blocked, as far as the access log
//! does not hold it: `query` (as it was sent, without the `?`), `headers` (an array of `{"name", "value"}`), `body` (`{"type",
//! "data"}`, `data` in the standard base64 with padding) and `client` (an IP address). Without `request` only the
//! sample attacks are tried. Nothing of the request is written to a log or to a file, and the answer never holds it.
//!
//! The limits: at most 63 fields, or 61 with a body (the head holds 64, and the `Host` is one of them, and so are the
//! `Content-Type` and the `Content-Length` that a body brings), a name of at most 256 bytes and a value of at most 4096 (the
//! limits of the kernel), a path of at most `samples::PATH_MOST` bytes so that the longest sample fits in the target, a query
//! that makes a target of at most 4096 bytes with the path, and a body of at most 1 MiB, which is what the kernel takes; the head of the request is as long as `proxy.max_head_bytes` allows, and a body longer than
//! `proxy.inspect_body` is cut, as the proxy cuts it. `Host` must be left out of `headers` or be the `host` of the probe.
//! `Content-Length`, `Transfer-Encoding` and `Content-Encoding` are refused, and so is a `Content-Type` when there is a
//! body: the framing is made from the body (see `inbound::conn::probe`). A CR, an LF or any control byte but HTAB in a
//! name or a value is refused, because it would start another field.
//!
//! The try runs on the admin process, one at a time (409 for the second), without the lock of the rules store. The
//! base is held (`RuleStore::hold`) so that it cannot be removed meanwhile; the edited bundle is written under
//! `tries/` (`RuleStore::scratch`) and thrown away at the end, whatever happens. 200 with the answer, 400 for input that
//! is refused, 404 for a `base` that the store does not have, 409 when another try runs or the rules store refuses,
//! 422 when a run fails (the inspector could not start with the rules, or no verdict came in time), 503 when the
//! audit log cannot take the line. The audit line has the action `try`, the edited generation as its target and the
//! base and the edited generation as `before` and `after`.
//!
//! The answer has the fingerprints and the engines and modes of the two generations, `request` (`null`, the answer that the
//! proxy gives before the rules see the request with the engine and the run that it was refused for, or the two runs and
//! what the edit does to it), `samples` (the counts, the places they were put in and the lists of the sample attacks that no
//! longer match a rule, newly match or did not match in the base, and the ones whose result changed) and `changed`. A request
//! counts as stopped when a rule decided on it, which in a generation that only detects is a match and no stop: the modes say
//! which of the two it is. A run says `kind`, the rule that decided, the rules that matched, `fixed` (the numbers among them
//! that no exclusion takes away, see `rules::tryout::compare::fixed`), `more`, `score` and `severity`: numbers of rules and
//! names of samples, and never anything of the request that was written.

use std::path::Path;
use std::sync::atomic::AtomicBool;

use http::StatusCode;
use serde_json::{Value, json};
use tukuyomi_kernel::Engine;

use self::body::{Asked, Body};
use super::import::derive_failed;
use super::{Caller, Waf, conflict, invalid, refused};
use crate::admin::audit::Outcome;
use crate::admin::server::{Answer, Req, json_body};
use crate::inbound::conn::probe::{Written, probed};
use crate::log::escaped;
use crate::rules::bundle::{Fingerprint, Manifest, Mode};
use crate::rules::command::describe;
use crate::rules::derive;
use crate::rules::routes::Routes;
use crate::rules::store::{Hold, RuleStore, StoreError};
use crate::rules::tryout::compare::{Pair, Seen, Tried, compare};
use crate::rules::tryout::samples::{self, Shape};
use crate::rules::tryout::{Case, Ran};

mod body;

/// The most bytes of the detail that the inspector gave, as in the answer of an import.
const DETAIL_MAX: usize = 512;
/// The answer of the proxy to the request that was written, before the rules see it: its status, the sentence of the
/// refusal, and the engine whose inspection reads the body (the types that are read depend on it) and the run that
/// engine is of.
#[derive(Clone, Copy)]
struct Refusal {
    status: u16,
    reason: &'static str,
    engine: Engine,
    run: &'static str,
}

/// What a try runs in one run: the cases, and the refusal of the request that was written, if the proxy would refuse it
/// for this engine.
struct Plan {
    cases: Vec<Case>,
    refused: Option<Refusal>,
}

/// The cases of the two runs, and the refusal of the request that was written when either engine is refused it (then it is in
/// neither run, so that both runs have the same cases to compare).
struct Plans {
    base: Vec<Case>,
    edited: Vec<Case>,
    refusal: Option<Refusal>,
}

/// One run to make: where the rules are, what they are, and the cases.
struct Side<'a> {
    dir: &'a Path,
    fingerprint: Fingerprint,
    engine: Engine,
    mode: Mode,
    routes: &'a Routes,
    cases: &'a [Case],
}

/// The name that a failure and the answer give the request that was written.
const WRITTEN: &str = "the request that was written";

fn seen(seen: &Seen) -> Value {
    json!({
        "kind": seen.kind.name(), "rule": seen.rule, "status": seen.status, "rules": seen.rules,
        "fixed": seen.fixed(), "more": seen.more, "score": seen.score, "severity": seen.severity,
    })
}

fn pair(pair: &Pair) -> Value {
    json!({"effect": pair.result().name(), "base": seen(&pair.base), "edited": seen(&pair.edited)})
}

/// What a try shows, as the answer has it.
fn answer(tried: &Tried, method: &str, request_refused: Option<Refusal>) -> Value {
    let list = |items: Vec<(&'static str, &'static str)>| -> Vec<Value> {
        items
            .into_iter()
            .map(|(name, place)| json!({"name": name, "place": place}))
            .collect()
    };
    let of = |items: &mut dyn Iterator<Item = &crate::rules::tryout::compare::SampleResult>| -> Vec<Value> {
        list(items.map(|s| (s.name, s.place.name())).collect())
    };
    let differ: Vec<Value> = tried
        .samples
        .iter()
        .filter(|s| s.pair.differs())
        .map(|s| {
            let mut one = pair(&s.pair);
            one["name"] = s.name.into();
            one["place"] = s.place.name().into();
            one
        })
        .collect();
    let request = match (&tried.request, request_refused) {
        (_, Some(refusal)) => json!({
            "proxy_answer": refusal.status, "reason": refusal.reason,
            "engine": refusal.engine.name(), "run": refusal.run,
        }),
        (Some(p), None) => pair(p),
        (None, None) => Value::Null,
    };
    json!({
        "request": request,
        "samples": {
            "tried": tried.samples.len(),
            "places": samples::places(method).into_iter().map(samples::Place::name).collect::<Vec<_>>(),
            "newly_passing": of(&mut tried.newly_passing()),
            "newly_stopped": of(&mut tried.newly_stopped()),
            "not_stopped_by_base": of(&mut tried.not_stopped_by_base()),
            "differ": differ,
        },
        "changed": tried.changed(),
    })
}

/// What a failed run says: which run, why, and the few bytes that the inspector said, every byte outside 0x20 to 0x7e as
/// `\xNN`.
fn failure(run: &'static str, ran: &Ran) -> Option<Value> {
    if ran.passed() {
        return None;
    }
    // A run whose requests all got a verdict still fails when the inspector did not stop cleanly, as the trial of an
    // import does (`import::report`).
    let why = match &ran.result {
        Err(failed) => describe(failed),
        Ok(_) => "the inspector did not stop cleanly; a process or a directory may be left behind"
            .to_owned(),
    };
    let mut out = json!({"error": "the try failed", "run": run, "failure": why});
    if let Some(detail) = &ran.detail {
        let line = detail.strip_suffix(b"\n").unwrap_or(detail);
        out["detail"] = escaped(&line[..line.len().min(DETAIL_MAX)]).into();
    }
    if !ran.clean {
        out["unclean"] = true.into();
    }
    Some(out)
}

/// The sentence of a refusal of the rules store for a try: the ones that speak of an import or of a generation as such
/// say what the try is about.
pub(super) fn try_refused(e: StoreError) -> Answer {
    match e.0 {
        "the bundle cannot be written to the rules store" => {
            conflict("the edited rules cannot be written to the rules store")
        }
        "the generation is being removed" => conflict("the base generation is being removed"),
        _ => refused(e),
    }
}

impl Waf {
    /// The generation `base` of the store, held so that it is not removed, and its directory. A base that is not in the
    /// store is 404, and one that is being removed is 409.
    fn held(
        &self,
        store: &dyn RuleStore,
        base: Fingerprint,
    ) -> Result<(Hold, std::path::PathBuf, Manifest), Answer> {
        let manifest = derive::base(store, base).map_err(derive_failed)?;
        let hold = store.hold(base).map_err(try_refused)?;
        // The directory is asked for after the hold is taken: a removal that has finished is found here.
        let dir = store
            .generation_dir(base)
            .map_err(|_| conflict("the base generation was removed"))?;
        Ok((hold, dir, manifest))
    }

    pub(super) fn tryout(&self, req: &Req, caller: &Caller<'_>) -> Answer {
        let body: Body = match json_body(req) {
            Ok(body) => body,
            Err(answer) => return answer,
        };
        let tryout = match body.request() {
            Ok(tryout) => tryout,
            Err(e) => return invalid(e),
        };
        let _trying = match self.trying() {
            Ok(guard) => guard,
            Err(answer) => return answer,
        };
        let store = match self.rules() {
            Ok(store) => store,
            Err(answer) => return answer,
        };
        let base = tryout.edit.base;
        let (hold, base_dir, manifest) = match self.held(store.as_ref(), base) {
            Ok(held) => held,
            Err(answer) => return answer,
        };
        if let Err(text) = self.trial.usable(manifest.engine()) {
            return Answer::error(StatusCode::BAD_REQUEST, text);
        }
        if let Err(text) = self.trial.usable(tryout.edit.engine(&manifest)) {
            return Answer::error(StatusCode::BAD_REQUEST, text);
        }
        let derived = match derive::derive(store.as_ref(), tryout.edit, &manifest) {
            Ok(derived) => derived,
            Err(e) => return derive_failed(e),
        };
        let edited = derived.bundle.fingerprint().hex();
        let base_hex = base.hex();
        // Each run gets the request as the engine of its rules would be shown it: the types of a body that are read depend on
        // the engine. A request that either engine would be refused for is not tried by any, and the answer says which.
        let Plans {
            base: base_cases,
            edited: edited_cases,
            refusal,
        } = match self.plans(&tryout.asked, manifest.engine(), derived.engine) {
            Ok(plans) => plans,
            Err(answer) => return answer,
        };
        let edited_manifest = match Manifest::parse(derived.bundle.manifest()) {
            Ok(manifest) => manifest,
            Err(_) => return Answer::error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
        };
        // Everything that can refuse the request has been checked: the line is written before anything starts.
        let event = caller
            .event("try", Outcome::Ok)
            .target(&edited)
            .change(&base_hex, &edited);
        if self.audit.write(&event).is_err() {
            return Answer::unavailable();
        }
        let scratch = match store.scratch(&derived.bundle) {
            Ok(scratch) => scratch,
            Err(e) => {
                self.note(caller, "try", Outcome::Failed, "store", &edited);
                return try_refused(e);
            }
        };
        let ran = self.runs(
            Side {
                dir: &base_dir,
                fingerprint: base,
                engine: manifest.engine(),
                mode: manifest.mode(),
                routes: manifest.routes(),
                cases: &base_cases,
            },
            Side {
                dir: &scratch.dir,
                fingerprint: scratch.fingerprint,
                engine: derived.engine,
                mode: derived.mode,
                routes: edited_manifest.routes(),
                cases: &edited_cases,
            },
        );
        // The bundle goes in any case, and the hold after it.
        let removed = store.scratch_remove(&scratch);
        drop(hold);
        let (base_ran, edited_ran) = match ran {
            Ok(ran) => ran,
            Err(text) => {
                self.note(caller, "try", Outcome::Failed, "trial", &edited);
                return Answer::error(StatusCode::INTERNAL_SERVER_ERROR, text);
            }
        };
        for (run, ran) in [("base", &base_ran), ("edited", &edited_ran)] {
            if let Some(body) = failure(run, ran) {
                self.note(caller, "try", Outcome::Failed, "trial", &edited);
                return Answer::json(StatusCode::UNPROCESSABLE_ENTITY, body);
            }
        }
        if removed.is_err() {
            self.note(caller, "try", Outcome::Failed, "store", &edited);
        }
        let (Ok(base_fates), Ok(edited_fates)) = (base_ran.result, edited_ran.result) else {
            return Answer::error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        };
        let tried = compare(&edited_cases, &base_fates, &edited_fates);
        let mut out = answer(&tried, &tryout.asked.method, refusal);
        out["base"] = base_hex.into();
        out["edited"] = edited.into();
        out["engine"] = manifest.engine().name().into();
        out["edited_engine"] = derived.engine.name().into();
        out["mode"] = manifest.mode().name().into();
        out["edited_mode"] = derived.mode.name().into();
        Answer::json(StatusCode::OK, out)
    }

    /// The cases of the two runs, with the request that was written in both or in neither.
    fn plans(&self, probe: &Asked, base: Engine, edited: Engine) -> Result<Plans, Answer> {
        let both = |with_request| {
            Ok::<_, Answer>((
                self.cases(probe, base, "base", with_request)?,
                self.cases(probe, edited, "edited", with_request)?,
            ))
        };
        let (first, second) = both(true)?;
        let refusal = first.refused.or(second.refused);
        if refusal.is_none() {
            return Ok(Plans {
                base: first.cases,
                edited: second.cases,
                refusal: None,
            });
        }
        let (first, second) = both(false)?;
        Ok(Plans {
            base: first.cases,
            edited: second.cases,
            refusal,
        })
    }

    /// The cases of one run, of the engine `engine`: the request that was written, if there is one and `with_request` and the
    /// proxy would not refuse it (else the refusal), and the samples.
    fn cases(
        &self,
        probe: &Asked,
        engine: Engine,
        run: &'static str,
        with_request: bool,
    ) -> Result<Plan, Answer> {
        let mut cases = Vec::new();
        let mut refused_request = None;
        let request = probe.request.as_ref().filter(|_| with_request);
        if let Some(request) = request {
            let fields: Vec<(&str, &str)> = request
                .fields
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_str()))
                .collect();
            let written = Written {
                wire: request.wire,
                method: &request.method,
                host: &request.host,
                target: &request.target,
                fields: &fields,
                body_type: request.body.as_ref().map(|(kind, _)| kind.as_str()),
                body: request.body.as_ref().map_or(&[][..], |(_, bytes)| bytes),
                engine,
            };
            match probed(&written, &self.terms) {
                Ok(made) => cases.push(Case::new(WRITTEN, None, request.client.as_deref(), made)),
                Err(reject) => {
                    refused_request = Some(Refusal {
                        status: reject.status().unwrap_or(400),
                        reason: reject.reason(),
                        engine,
                        run,
                    });
                }
            }
        }
        let shape = Shape {
            wire: probe.wire,
            host: &probe.host,
            method: &probe.method,
            path: &probe.path,
            arg: &probe.arg,
            engine,
            client: probe.request.as_ref().and_then(|r| r.client.as_deref()),
        };
        match samples::cases(&shape, &self.terms) {
            Ok(more) => cases.extend(more),
            Err(reject) => {
                return Err(Answer::json(
                    StatusCode::BAD_REQUEST,
                    json!({"error": reject.reason()}),
                ));
            }
        }
        Ok(Plan {
            cases,
            refused: refused_request,
        })
    }

    /// The two runs, the base first. The second is not made when the first did not pass.
    fn runs(&self, base: Side<'_>, edited: Side<'_>) -> Result<(Ran, Ran), &'static str> {
        let stop: &AtomicBool = &self.stopping;
        let run = |side: &Side<'_>| {
            self.trial.tryout(
                side.dir,
                side.fingerprint,
                side.engine,
                side.mode,
                side.routes,
                side.cases,
                stop,
            )
        };
        let first = run(&base)?;
        if !first.passed() {
            return Ok((
                first,
                Ran {
                    result: Ok(Vec::new()),
                    detail: None,
                    clean: true,
                },
            ));
        }
        let second = run(&edited)?;
        Ok((first, second))
    }
}
