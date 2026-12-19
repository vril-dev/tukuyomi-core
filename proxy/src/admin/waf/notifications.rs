//! The route of the notification process, `GET /api/notifications`.
//!
//! The answer is `{"configured": false}` when the configuration has no `notifications`; `{"configured": true, "phase":
//! "unconfirmed"}` when it has and the process has written no state; and, when the state file is read, `{"configured",
//! "phase", "updated_at_ms", "status", "inspector", "refusals", "last_at_ms", "last_result", "waiting", "failed",
//! "dropped"}`, where `status`, `inspector`, `refusals`, `last_at_ms` and `last_result` are left out while they are not
//! known. `phase` is that of the file (`running`, `stopping`, `stopped`) or one that this route adds: `stale`, for a
//! `running` or `stopping` state that was written 30 seconds ago or more (only the time of that write is shown with it:
//! the state of a process that has stopped writing is not the state of now), and `unconfirmed`, when the time of the file
//! is in the future or the clock is not known. A `stopped` state is shown as it is however old it is. A state file that
//! is not one that the process writes, that is a link, or cannot be read gives 503 as the other routes do.
//!
//! The answer is made from the words and the numbers that were checked, never from the file as it is, and the route
//! does not open the URL, the key or the authorities, nor start any send: what is sent is the business of the process
//! that runs all the time, and of the command that tries it.

use http::StatusCode;
use serde_json::{Value, json};

use super::Waf;
use crate::admin::server::Answer;
use crate::run::delivery::snapshot::{Found, Phase, Stored, read};
use crate::run::host;

/// The age of a state that makes it stale: the process writes at least every 10 seconds.
const STALE_MS: u64 = 30_000;

/// The state `stored`, as the route shows it at `now_ms` (`None`: the clock is not known).
fn shown(stored: &Stored, now_ms: Option<u64>) -> Value {
    let Some(now) = now_ms.filter(|now| *now >= stored.updated_at_ms) else {
        return json!({"configured": true, "phase": "unconfirmed"});
    };
    let running = matches!(stored.phase, Phase::Running | Phase::Stopping);
    if running && now - stored.updated_at_ms >= STALE_MS {
        return json!({"configured": true, "phase": "stale", "updated_at_ms": stored.updated_at_ms});
    }
    let mut body = json!({
        "configured": true,
        "phase": stored.phase.word(),
        "updated_at_ms": stored.updated_at_ms,
        "waiting": stored.waiting,
        "failed": stored.failed,
        "dropped": stored.dropped,
    });
    for (key, word) in [
        ("status", stored.status),
        ("inspector", stored.inspector),
        ("refusals", stored.refusals),
    ] {
        if let Some(word) = word {
            body[key] = word.into();
        }
    }
    if let Some((at, word)) = stored.last {
        body["last_at_ms"] = at.into();
        body["last_result"] = word.into();
    }
    body
}

impl Waf {
    pub(super) fn notifications(&self) -> Answer {
        let Some(dir) = &self.notifications else {
            return Answer::json(StatusCode::OK, json!({"configured": false}));
        };
        let Ok(uid) = host::fs_uid() else {
            return Answer::unavailable();
        };
        match read(dir, uid) {
            Err(()) => Answer::unavailable(),
            Ok(Found::Missing) => Answer::json(
                StatusCode::OK,
                json!({"configured": true, "phase": "unconfirmed"}),
            ),
            Ok(Found::Stored(stored)) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .and_then(|since| u64::try_from(since.as_millis()).ok());
                Answer::json(StatusCode::OK, shown(&stored, now))
            }
        }
    }
}

#[cfg(test)]
mod tests;
