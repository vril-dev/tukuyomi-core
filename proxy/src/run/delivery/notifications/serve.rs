//! The loop of the notification process: the observations, the notices that they make, the queue, and the file of
//! the state, in one task. Nothing runs at the same time but what has a place of its own: one observation, one attempt
//! to send, one write of the state file (and one lookup of a name, which `Lookup` keeps to one).
//!
//! The loop waits for the first of: the stop, the write of the state, the attempt that is being sent, the time of the
//! next observation, the observation, and the time at which the queue needs a look (a next attempt, the end of the life
//! of an event). Observations go on while a notice is sent, and the notice goes on while the observation is made. A round
//! of observation that is late by a whole step, or that is still under way when the time of the next one comes, is not
//! made up for: it is given up, with its result if it has one, the engine is told that it was missed, and the next
//! observation is a new base. The state file is written at most once at a time, and what is to be written while a
//! write runs is only the last of it.
//!
//! The stop ends the loop: what waits is thrown away and counted, the service manager is told, the state says
//! `stopping`, and the attempt that is being sent and the write of the state go on together for at most 5 seconds from
//! the stop (the attempt has its own time as well); then the state says `stopped`. There is one writer of the state
//! file all the time: a write that has not ended when its time is over is not followed by another, not even one that
//! waited (the process says so and ends), so that two writers never touch the same file. The lock of the directory goes
//! into each write and is given back when the write ends: a write that is still under way when the process stops
//! waiting for it keeps the lock, so that no other process takes the directory before it ends. Nothing that waits is
//! kept for another run.

use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::task::JoinHandle;
use tokio::time::{Instant, Sleep, sleep_until};

use super::queue::Queue;
use super::sample::{Observed, observe};
use super::snapshot::{Dir, Phase, Stored, result_word};
use super::state::{Engine, Judge, View};
use super::webhook::State;
use super::{Fault, Hook, Lookup};
use crate::log::Log;
use crate::run::notify::Notify as ServiceNotify;

/// The most time that a stop gives to the attempt that is being sent, and to the last writes of the state.
pub(super) const STOP_GRACE: Duration = Duration::from_secs(5);
/// A time that is never reached: where the timer rests when it has nothing to wait for.
const FAR: Duration = Duration::from_secs(365 * 24 * 3600);

/// What the loop is made for.
pub(super) struct Plan {
    /// The status listener of the proxy.
    pub(super) listen: SocketAddr,
    pub(super) judge: Judge,
    /// The time between two observations.
    pub(super) every: Duration,
    /// The directory of the state, which the process holds the lock on: each write holds it too, until it ends.
    pub(super) dir: Arc<Dir>,
    /// How the state is written to the directory (`snapshot::write`).
    pub(super) write: Write,
    /// The time that a stop gives (`STOP_GRACE`).
    pub(super) grace: Duration,
}

/// A write of the state file, which a test replaces by a slow one.
pub(super) type Write = fn(&Path, &[u8]) -> io::Result<()>;

/// The second-ish of the wall clock in milliseconds: for what the state file shows, never for waiting.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| u64::try_from(since.as_millis()).ok())
        .unwrap_or_default()
}

/// The state that the process writes first, before it says that it is ready.
pub(super) fn first() -> Stored {
    Stored {
        updated_at_ms: now_ms(),
        phase: Phase::Running,
        status: None,
        inspector: None,
        refusals: None,
        last: None,
        waiting: 0,
        failed: 0,
        dropped: 0,
    }
}

fn stored(phase: Phase, view: View, queue: &Queue) -> Stored {
    Stored {
        updated_at_ms: now_ms(),
        phase,
        status: view.status.map(State::word),
        inspector: view.inspector.map(State::word),
        refusals: view.refusals.map(State::word),
        last: queue.last.map(|last| (last.at_ms, result_word(last.fault))),
        waiting: u8::try_from(queue.waiting()).unwrap_or(u8::MAX),
        failed: queue.failed,
        dropped: queue.dropped,
    }
}

/// The writes of the state file: one at a time, on a thread of the blocking pool, and the latest only when one runs.
struct Writer {
    dir: Arc<Dir>,
    write: Write,
    running: Option<JoinHandle<io::Result<()>>>,
    pending: Option<Vec<u8>>,
    /// The last write failed, which is told once and not again until one has gone well.
    failing: bool,
}

impl Writer {
    fn new(dir: Arc<Dir>, write: Write) -> Writer {
        Writer {
            dir,
            write,
            running: None,
            pending: None,
            failing: false,
        }
    }

    /// The lock of the directory goes into the write and is given back when the write ends, whether or not the loop
    /// still waits for it: the thread of the blocking pool outlives a runtime that is shut down in the background.
    fn start(&mut self, bytes: Vec<u8>) {
        let (dir, write) = (self.dir.clone(), self.write);
        self.running = Some(tokio::task::spawn_blocking(move || {
            write(dir.path(), &bytes)
        }));
    }

    /// Whether no write runs and none waits.
    fn idle(&self) -> bool {
        self.running.is_none() && self.pending.is_none()
    }

    /// Has `stored` written: now if no write runs, else after the one that runs, and then only this.
    fn submit(&mut self, stored: &Stored, log: &Log) {
        let Some(bytes) = stored.encode() else {
            self.fail(log);
            return;
        };
        if self.running.is_none() {
            self.start(bytes);
        } else {
            self.pending = Some(bytes);
        }
    }

    fn fail(&mut self, log: &Log) {
        if !self.failing {
            self.failing = true;
            log.line("notifications: the notification state cannot be written");
        }
    }

    /// Takes in a write that has ended, and starts the one that waited if `may_start`, which is looked at at once so
    /// that its end wakes the task. After the time of a stop the one that waited is not started: it stays, and the
    /// writer is not idle.
    fn poll(&mut self, cx: &mut Context<'_>, log: &Log, may_start: bool) {
        while let Some(handle) = self.running.as_mut() {
            let Poll::Ready(done) = Pin::new(handle).poll(cx) else {
                return;
            };
            self.running = None;
            match done {
                Ok(Ok(())) => self.failing = false,
                _ => self.fail(log),
            }
            if may_start && let Some(bytes) = self.pending.take() {
                self.start(bytes);
            }
        }
    }
}

/// A piece of work that is under way, and that the loop polls.
type Round<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

enum Wake {
    Stop,
    Sent(Result<u16, Fault>),
    Seen(Observed),
    Tick,
    Look,
}

/// What the loop waits for besides the stop and the writes: the attempt that is being sent, the observation that is
/// being made, the time of the next observation, and the time at which the queue needs a look.
struct Work<'a> {
    sending: Option<Round<'a, Result<u16, Fault>>>,
    observing: Option<Round<'a, Observed>>,
    tick: Pin<Box<Sleep>>,
    look: Pin<Box<Sleep>>,
}

impl Work<'_> {
    /// The first of the things that are ready, in this order: the stop, the end of a write (which is taken in), the
    /// attempt, the time of the next observation, the observation, the look at the queue. The time of the next
    /// observation comes before the result of the one that is under way: when both are ready the loop was held up, and
    /// the round that was begun is given up (`Wake::Tick` skips it) and not counted as one that read in time.
    fn ready(
        &mut self,
        cx: &mut Context<'_>,
        stop: &mut Pin<&mut dyn Future<Output = ()>>,
        writer: &mut Writer,
        log: &Log,
    ) -> Poll<Wake> {
        if stop.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Wake::Stop);
        }
        writer.poll(cx, log, true);
        if let Some(attempt) = self.sending.as_mut()
            && let Poll::Ready(result) = attempt.as_mut().poll(cx)
        {
            self.sending = None;
            return Poll::Ready(Wake::Sent(result));
        }
        if self.tick.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Wake::Tick);
        }
        if let Some(round) = self.observing.as_mut()
            && let Poll::Ready(seen) = round.as_mut().poll(cx)
        {
            self.observing = None;
            return Poll::Ready(Wake::Seen(seen));
        }
        if self.look.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Wake::Look);
        }
        Poll::Pending
    }
}

/// Runs until `stop` is ready, and ends as the head of this file says.
pub(super) async fn serve(
    hook: &Hook,
    lookup: &Lookup,
    plan: &Plan,
    notify: &ServiceNotify,
    log: &Log,
    mut stop: Pin<&mut dyn Future<Output = ()>>,
) {
    let mut engine = Engine::new(plan.judge);
    let mut queue = Queue::new();
    let mut writer = Writer::new(plan.dir.clone(), plan.write);
    let mut next = Instant::now();
    let mut work = Work {
        sending: None,
        observing: None,
        tick: Box::pin(sleep_until(next)),
        look: Box::pin(sleep_until(Instant::now() + FAR)),
    };
    loop {
        let woken = poll_fn(|cx| work.ready(cx, &mut stop, &mut writer, log)).await;
        let now = Instant::now();
        let mut changed = true;
        match woken {
            Wake::Stop => break,
            Wake::Tick => {
                // A round that was not made, for the time it was late or because the last one is not over (it is
                // given up, with its result if it has one), is not an increase of nothing. The next round is
                // counted from the time that this one began.
                let late = now.saturating_duration_since(next) >= plan.every;
                if late || work.observing.is_some() {
                    engine.skipped();
                }
                work.observing = Some(Box::pin(observe(plan.listen)));
                next = now + plan.every;
                work.tick.as_mut().reset(next);
                changed = false;
            }
            Wake::Seen(seen) => {
                for notice in engine.observe(now, seen) {
                    // The state has changed: what a repeat of it says is gone, whether the notice of the change can
                    // be made or not.
                    if !notice.repeat() {
                        queue.supersede(notice.kind());
                    }
                    match hook.prepare(&notice) {
                        Ok(body) => {
                            if queue.push(notice, body, now) {
                                engine.queued(notice.kind(), now);
                            }
                        }
                        Err(_) => queue.unmade(now_ms()),
                    }
                }
            }
            Wake::Sent(result) => {
                let failed = queue.failed;
                queue.finished(result, now, now_ms());
                if queue.failed > failed {
                    let word = queue.last.and_then(|last| last.fault).map(Fault::word);
                    log.line(&format!(
                        "notifications: a notice was not delivered: {}",
                        word.unwrap_or("unknown")
                    ));
                }
            }
            Wake::Look => {}
        }
        if work.sending.is_none()
            && let Some(attempt) = queue.due(now)
        {
            work.sending = Some(Box::pin(hook.send(lookup, attempt.body, attempt.deadline)));
            changed = true;
        }
        work.look
            .as_mut()
            .reset(queue.wake().unwrap_or_else(|| now + FAR));
        if changed {
            writer.submit(&stored(Phase::Running, engine.view(), &queue), log);
        }
    }
    let begun = Instant::now();
    queue.stop();
    drop(work.observing.take());
    notify.stopping(log);
    let end = begun + plan.grace;
    writer.submit(&stored(Phase::Stopping, engine.view(), &queue), log);
    // The attempt that is being sent and the write go on together, each for what it has: the attempt for its own time
    // and the time of the stop, the write for the time of the stop. Once that time is over, a write that waited is not
    // started.
    let mut over = Box::pin(sleep_until(end));
    poll_fn(|cx| {
        let late = over.as_mut().poll(cx).is_ready();
        writer.poll(cx, log, !late);
        if let Some(attempt) = work.sending.as_mut()
            && let Poll::Ready(result) = attempt.as_mut().poll(cx)
        {
            work.sending = None;
            queue.finished(result, Instant::now(), now_ms());
        }
        if (work.sending.is_none() && writer.idle()) || late {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    if work.sending.take().is_some() {
        queue.abandoned(now_ms());
    }
    if !writer.idle() {
        // The write has not ended, or one waited and was not begun: another is not begun beside it. The state stays as
        // it is. The write that runs holds the lock of the directory until it ends.
        writer.fail(log);
        return;
    }
    writer.submit(&stored(Phase::Stopped, engine.view(), &queue), log);
    let mut over = Box::pin(sleep_until(Instant::now() + plan.grace));
    poll_fn(|cx| {
        let late = over.as_mut().poll(cx).is_ready();
        writer.poll(cx, log, !late);
        if writer.idle() || late {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    if !writer.idle() {
        writer.fail(log);
    }
}

#[cfg(test)]
mod tests;
