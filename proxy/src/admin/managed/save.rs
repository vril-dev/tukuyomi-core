//! The saving of a version that is not put in force, `POST /api/managed/save`: the steps of the saving that puts it in
//! force (see `import`), but for the last, so that the certificates of the sites of the version can be issued first (see
//! `issue`) and the version put in force afterwards by its name (`POST /api/managed/activate`).
//!
//! The body is `{"version", "files", "expect"?}` as for the check: `expect` may be there or not and is read over without a
//! look at its form, so that a client can send the body of the saving as it is; nothing here depends on the version
//! that the store chooses, and `current` is not changed. The steps, and the first that refuses answers:
//! 1. The seat of the check (see `import`): one that another request holds is 503. A main file that had no `managed` when
//!    the process started is 409 at once.
//! 2. The body, the files and the version, as for the saving: a refusal is 400 with its sentence and its place. Not
//!    audited.
//! 3. The right to change (one change at a time, as for the saving, its job included: another one under way is 409 and a
//!    process that stops is 503), the main file read again (a refusal is 409, audited as denied: `managed`,
//!    `configuration`), and the managed store (one that cannot be opened is 500). The proxy is not asked: nothing is put
//!    in force.
//! 4. The version with the main file and the files of the request and of the store, as for the saving: a refusal is 400
//!    with its sentence and its place; a rules store that cannot be read is 500. Not audited. The seat of the check is
//!    given back here.
//! 5. The audit log takes the line `managed-save`, with the name of the version, before anything is saved: one that it
//!    does not take is 503, and nothing is saved.
//! 6. The files and the version are put in the store under its lock, as for the saving (a refusal is audited as failed:
//!    `store`, `version`, `configuration`).
//!
//! The answer is 200 with `version`, the name of the version, and `placed`, what its write found (`created`, `existing`
//! or `recreated`). A version that is saved and never put in force stays in the store, and is removed as any other
//! (`DELETE /api/managed/versions/<name>`); the certificates issued for it are cleaned up with it when no other version
//! names their hosts.

use http::StatusCode;
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::json;

use super::import::{Files, body_of, invalid};
use super::job::Caller;
use super::routes::{Managed, conflict, failed, unmanaged};
use crate::admin::audit::Outcome;
use crate::admin::server::{Answer, Req};
use crate::admin::users::auth::{Cx, Who};
use crate::managed::import::{self, Refused};
use crate::managed::{ManagedError, Store, sent};
use crate::rules::bundle::{hex, sha256};

/// The action of the audit log for the line that comes before anything is saved.
const SAVE: &str = "managed-save";

/// The body of the request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    /// The version that the client saw chosen, which the saving does not look at.
    #[serde(default, rename = "expect")]
    _expect: IgnoredAny,
    /// Read by `managed::sent`, in the form of a version.
    #[serde(rename = "version")]
    _version: IgnoredAny,
    files: Files,
}

impl Managed {
    pub(super) fn save(&self, req: &Req, who: &Who, cx: &Cx<'_>) -> Answer {
        let checking = match self.check_seat() {
            Ok(seat) => seat,
            Err(answer) => return answer,
        };
        let Some(dir) = self.dir.as_deref() else {
            return unmanaged();
        };
        let body: Body = match body_of(req) {
            Ok(body) => body,
            Err(answer) => return answer,
        };
        let files = match body.files.contents() {
            Ok(files) => files,
            Err(answer) => return answer,
        };
        drop(body);
        let version = match sent(&req.body) {
            Ok(version) => version,
            Err(objection) => return invalid(&objection),
        };
        let name = hex(&sha256(&version));
        let caller = Caller::of(who, cx);
        let seat = match self.seat() {
            Ok(seat) => seat,
            Err(answer) => return answer,
        };
        let built = match self.main_file(dir) {
            Ok(built) => built,
            Err((reason, words)) => {
                let event = caller.event(SAVE, Outcome::Denied);
                let _ = self.audit.write(&event.target(&name).reason(reason));
                return conflict(words);
            }
        };
        let store = match Store::open(dir) {
            Ok(store) => store,
            Err(e) => return failed(e),
        };
        let import = match import::from_request(&built, &store, version, files) {
            Ok(import) => import,
            Err(Refused::Input(objection)) => return invalid(&objection),
            Err(Refused::Rules(e)) => return failed(ManagedError(e.0)),
        };
        drop(checking);
        let event = caller.event(SAVE, Outcome::Ok).target(&name);
        if self.audit.write(&event).is_err() {
            return Answer::unavailable();
        }
        let placed = match self.place_saved(&caller, SAVE, &name, built, &store, &import) {
            Ok(placed) => placed,
            Err(answer) => return answer,
        };
        drop(seat);
        Answer::json(StatusCode::OK, json!({"version": name, "placed": placed}))
    }
}

#[cfg(test)]
mod tests;
