//! How the tasks of quinn run in the loop of the proxy.
//!
//! quinn runs one task for each endpoint and one for each connection, and asks its `Runtime` to start them. The
//! `Runtime` here takes the timers and the UDP sockets from quinn's own for tokio, and sends each task through a
//! channel to the main loop, which puts it into a `JoinSet` of its own (`Tasks`), apart from the tasks of the
//! connections, and polls it with the rest of what it waits for. quinn starts a task when an endpoint is made and when
//! an attempt is accepted, and both are calls that the loop makes, so a task is sent at most once for each endpoint and
//! each connection that the loop makes: the room of the channel is that of the connections and of the listeners. A
//! task that could not be sent is not started and has a line, which cannot happen.
//!
//! The `JoinSet` is not behind a lock, and quinn is not given a handle to it: the loop owns it, and an empty one
//! leaves no waker behind. A task that panics has a line (`panicked`), unless it panics while it holds a lock of quinn:
//! the destructor of quinn's driver then takes the lock again and panics a second time, which ends the process (see
//! `inbound::http3`).

use std::fmt;
use std::future::Future;
use std::io;
use std::net::UdpSocket;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use quinn::{AsyncTimer, AsyncUdpSocket, Runtime, TokioRuntime};
use tokio::sync::mpsc;
use tokio::task::{JoinError, JoinSet};

use crate::log::Log;

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The `Runtime` that quinn is given.
pub struct Spawner {
    sent: mpsc::Sender<Task>,
    log: Log,
}

impl fmt::Debug for Spawner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Spawner(..)")
    }
}

impl Runtime for Spawner {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn AsyncTimer>> {
        TokioRuntime.new_timer(at)
    }

    fn spawn(&self, task: Task) {
        if self.sent.try_send(task).is_err() {
            self.log.line("quic: a task of quinn could not be started");
        }
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        TokioRuntime.wrap_udp_socket(socket)
    }

    fn now(&self) -> Instant {
        TokioRuntime.now()
    }
}

/// The tasks that quinn has started: the ones that wait in the channel and the ones that run.
pub struct Tasks {
    sent: mpsc::Receiver<Task>,
    running: JoinSet<()>,
}

/// The `Runtime` for quinn and the `Tasks` that the loop holds, with room in the channel for `room` tasks.
pub fn runtime(room: usize, log: Log) -> (Arc<Spawner>, Tasks) {
    let (sender, sent) = mpsc::channel(room.max(1));
    (
        Arc::new(Spawner { sent: sender, log }),
        Tasks {
            sent,
            running: JoinSet::new(),
        },
    )
}

impl Tasks {
    /// Takes in the tasks that quinn has started, and gives the end of one that is over, if there is one.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), JoinError>> {
        while let Poll::Ready(Some(task)) = self.sent.poll_recv(cx) {
            self.running.spawn(task);
        }
        match self.running.poll_join_next(cx) {
            Poll::Ready(Some(done)) => Poll::Ready(done),
            Poll::Ready(None) | Poll::Pending => Poll::Pending,
        }
    }

    /// No task is started or waits to be.
    pub fn is_empty(&self) -> bool {
        self.running.is_empty() && self.sent.is_empty()
    }

    /// Aborts the tasks that run and drops the ones that wait.
    pub fn abort_all(&mut self) {
        while self.sent.try_recv().is_ok() {}
        self.running.abort_all();
    }

    /// The end of the next task that is over; none when no task runs.
    pub async fn join_next(&mut self) -> Option<Result<(), JoinError>> {
        self.running.join_next().await
    }
}

/// Said when a task of quinn panicked.
pub fn panicked(done: Result<(), JoinError>, log: &Log) {
    if let Err(e) = done
        && e.is_panic()
    {
        log.line("quic: a task panicked");
    }
}
