//! What the admin process does to ask a socket unit for work that it may not do itself (see `run::remote`): the issue of
//! the certificates of a version (`acme serve`), and the fetch and the import of a reputation list (`reputation
//! serve`). The admin process reaches no CA and no provider, and holds no account key, no certificate key and no URL;
//! it connects to the socket that the configuration names (`admin.acme_socket`, `admin.reputation_socket`), says what
//! it wants in one line, and reads what the command says. A part of the admin process that does this has one `Remote`.
//!
//! A run takes longer than the answer of a request may (a certificate waits for the CA, a list for the provider), so a
//! request that passes its checks is answered at once (202) and the run goes on a thread of its own, as a change of the
//! managed configuration does (see `managed::job`); the end is read later, by a route of the part. One run at a time
//! for a `Remote`: the right to run (`Remote::seat`) is taken before the line of the audit log that comes before the
//! work, and given back when the run ends, also when it ends in a panic. A request that finds it taken is 409; a
//! process that stops gives none (503). Only the last run is kept, in memory, and it is gone when the process stops: a
//! run that goes on then goes on in its unit, and its answer is not read.
//!
//! The run is `{"kind", "actor", "target", "started", "ended", "state", "result", "reason", "lines"}`: `kind` is what
//! the part asked for (`issue`, `fetch`, `import`), `target` the version of an issue and the SHA-256 of a list that
//! was sent (none for a fetch), `started` and `ended` seconds since the epoch, `state` `running` or `ended` (`ended`,
//! `result` and `reason` are `null` while it runs). `result` is `done` (the command ended with 0), `failed` (1),
//! `refused` (2: the request, the configuration or the version was refused), or `unreachable` (no answer; `reason` is
//! the word of the kind, `missing`, `denied`, `busy`, `timeout` or `cut`, see `run::remote::Fault`). `lines` are the
//! lines that the command wrote before its last line, as they came, which are fixed sentences and the result lines of
//! the command: nothing of a URL, a name or an address of the other end (the commands write none).
//!
//! The limit that the admin process keeps itself (the unit and the command keep theirs as well: the socket takes one
//! connection at a time, and the command looks at its own records): a key put on hold, `Remote::hold`, is refused until
//! its time has passed (429 with a fixed sentence, which is not written to the audit log, so that it cannot fill it).
//! The part decides the keys and the times: only a fetch uses it, for a minute from its start, whatever its end. A
//! failed fetch has no other limit than that minute (the command refuses a fetch only within 10 minutes of a list that
//! was put in). The issue of certificates has none here: the command keeps the record of the hosts that the CA found
//! wrong, which the failed validations of the CA are about. At most 32 keys are kept, the oldest one goes first.

use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use http::StatusCode;
use serde_json::{Value, json};

use super::server::Answer;
use super::users::now_ms;
use crate::log::Log;
use crate::run::remote::{self, Request};

/// The most keys that are held at once.
const HELD_MAX: usize = 32;

/// The right to run, held to the end of the run. It is given back when it is dropped.
pub(super) struct Seat(Arc<AtomicBool>);

impl Drop for Seat {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// What the last run was, and how it ended.
#[derive(Clone, Debug)]
struct Run {
    kind: &'static str,
    actor: String,
    target: Option<String>,
    started: u64,
    end: Option<End>,
}

#[derive(Clone, Debug)]
struct End {
    at: u64,
    result: &'static str,
    reason: Option<&'static str>,
    lines: Vec<String>,
}

impl Run {
    fn json(&self) -> Value {
        let end = self.end.as_ref();
        json!({
            "kind": self.kind,
            "actor": self.actor,
            "target": self.target,
            "started": self.started,
            "ended": end.map(|end| end.at),
            "state": if end.is_some() { "ended" } else { "running" },
            "result": end.map(|end| end.result),
            "reason": end.and_then(|end| end.reason),
            "lines": end.map(|end| end.lines.as_slice()),
        })
    }
}

/// What to ask for, and what to do about how it ends.
pub(super) struct Task {
    pub(super) kind: &'static str,
    pub(super) actor: String,
    pub(super) target: Option<String>,
    pub(super) request: Request,
    /// The list that an `import` sends.
    pub(super) body: Vec<u8>,
    /// Writes the line of the audit log for a run that did not end with `done`, with the fixed word of why.
    pub(super) failed: Box<dyn FnOnce(&'static str) + Send>,
}

/// The way to one socket unit, and the last run.
pub(super) struct Remote {
    socket: Option<PathBuf>,
    /// The time that a run may take, the connect and the work of the command included.
    wait: Duration,
    seat: Arc<AtomicBool>,
    last: Arc<Mutex<Option<Run>>>,
    held: Arc<Mutex<Vec<(String, Instant)>>>,
    /// The records of the process, for a run that panics.
    log: Log,
    stopping: AtomicBool,
}

impl Remote {
    /// The way to the unit whose socket is `socket` (none: the configuration names none, and nothing is asked), for runs
    /// that may take `wait`; `log` takes the line of a run that panics.
    pub(super) fn new(socket: Option<&Path>, wait: Duration, log: Log) -> Remote {
        Remote {
            socket: socket.map(Path::to_path_buf),
            wait,
            seat: Arc::new(AtomicBool::new(false)),
            last: Arc::new(Mutex::new(None)),
            held: Arc::new(Mutex::new(Vec::new())),
            log,
            stopping: AtomicBool::new(false),
        }
    }

    /// Whether the configuration names a socket.
    pub(super) fn configured(&self) -> bool {
        self.socket.is_some()
    }

    /// Tells that the process is stopping, so that no run starts.
    pub(super) fn interrupt(&self) {
        self.stopping.store(true, Ordering::SeqCst);
    }

    /// The last run as the API shows it; `null` for none.
    pub(super) fn last(&self) -> Value {
        let last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        last.as_ref().map_or(Value::Null, Run::json)
    }

    /// The right to run: a process that stops gives none (503), and a run under way holds it (409).
    pub(super) fn seat(&self) -> Result<Seat, Answer> {
        if self.stopping.load(Ordering::SeqCst) {
            return Err(Answer::unavailable());
        }
        match self
            .seat
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(Seat(self.seat.clone())),
            Err(_) => Err(Answer::error(
                StatusCode::CONFLICT,
                "a run of the unit is under way",
            )),
        }
    }

    /// How long `key` is still on hold, if it is.
    pub(super) fn held(&self, key: &str) -> Option<Duration> {
        let now = Instant::now();
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.retain(|(_, until)| *until > now);
        held.iter()
            .find(|(name, _)| name == key)
            .map(|(_, until)| *until - now)
    }

    /// Puts `key` on hold for `time`.
    pub(super) fn hold(&self, key: &str, time: Duration) {
        hold(&self.held, key, time);
    }

    /// Starts the run of `task` on a thread of its own, which holds `seat` to its end. The answer is the run, as `last`
    /// shows it. A thread that cannot be started is 503, and the run is not kept.
    pub(super) fn go(&self, seat: Seat, task: Task) -> Result<Value, Answer> {
        let Some(socket) = self.socket.clone() else {
            return Err(Answer::error(
                StatusCode::CONFLICT,
                "the configuration names no socket for this",
            ));
        };
        let run = Run {
            kind: task.kind,
            actor: task.actor.clone(),
            target: task.target.clone(),
            started: now_ms() / 1000,
            end: None,
        };
        // The place is held until the run is in it, so that the thread cannot end before and find another.
        let mut place = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let (last, wait, log) = (self.last.clone(), self.wait, self.log.clone());
        let spawned = thread::Builder::new()
            .name("remote-run".into())
            .spawn(move || finish(seat, &socket, wait, task, &last, &log));
        match spawned {
            Ok(_) => {
                let shown = run.json();
                *place = Some(run);
                Ok(shown)
            }
            Err(_) => Err(Answer::error(
                StatusCode::SERVICE_UNAVAILABLE,
                "the run cannot be started",
            )),
        }
    }
}

fn hold(held: &Mutex<Vec<(String, Instant)>>, key: &str, time: Duration) {
    let Some(until) = Instant::now().checked_add(time) else {
        return;
    };
    let mut held = held.lock().unwrap_or_else(PoisonError::into_inner);
    held.retain(|(name, _)| name != key);
    held.push((key.to_owned(), until));
    if held.len() > HELD_MAX {
        held.remove(0);
    }
}

/// The thread of a run: asks the unit, writes how it ended, and gives back the right to run.
fn finish(
    seat: Seat,
    socket: &Path,
    wait: Duration,
    task: Task,
    last: &Mutex<Option<Run>>,
    log: &Log,
) {
    let asked = panic::catch_unwind(AssertUnwindSafe(|| {
        remote::ask(socket, &task.request, &task.body, wait)
    }));
    let (result, reason, lines) = match asked {
        Ok(Ok(reply)) => match reply.code {
            0 => ("done", None, reply.lines),
            1 => ("failed", None, reply.lines),
            _ => ("refused", None, reply.lines),
        },
        Ok(Err(fault)) => ("unreachable", Some(fault.word()), Vec::new()),
        Err(_) => {
            log.line("admin: a run of a socket unit panicked");
            ("failed", Some("panic"), Vec::new())
        }
    };
    if result != "done" {
        // A line that cannot be written is the audit log's own fault, and the run has ended all the same.
        let line =
            panic::catch_unwind(AssertUnwindSafe(|| (task.failed)(reason.unwrap_or(result))));
        if line.is_err() {
            log.line("admin: the line of a run that failed could not be written");
        }
    }
    let mut place = last.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(run) = place.as_mut() {
        run.end = Some(End {
            at: now_ms() / 1000,
            result,
            reason,
            lines,
        });
    }
    // Given back while the end is written, so that a client that reads the end finds the right to run free.
    drop(seat);
    drop(place);
}

#[cfg(test)]
mod tests;
