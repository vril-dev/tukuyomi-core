//! The requests of a connection that are open, and the connection that is wound down for them.
//!
//! A request is open from the moment the connection takes its stream (`Guard::enter`) until the guard is dropped: with
//! its response, or with the task of the stream if that ends without one. A response holds a second guard (`again`) for
//! the time that the client takes the end of it in. `Life` is what the task of the connection (see `drive`) looks at: the
//! number of the requests that were read as far as their head, whether any is open, when the last one ended, and
//! whether the connection is to be wound down; the task is woken when one of the requests ends or when the connection
//! is told to wind down.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Waker;

use tokio::time::Instant;

use super::Link;
use crate::inbound::session::{Progress, lock};

/// The requests of a connection: those that were read to their HEADERS, and those that are open.
pub struct Life {
    pub(super) served: AtomicU64,
    active: AtomicU64,
    /// When the last request ended (the accept, before there was one).
    last_end: Mutex<Instant>,
    /// No more requests are taken: the connection is to be wound down.
    wind_down: AtomicBool,
    /// The task of the connection, woken when something here changes.
    parked: Mutex<Option<Waker>>,
}

impl Life {
    pub fn new(accept: Instant) -> Life {
        Life {
            served: AtomicU64::new(0),
            active: AtomicU64::new(0),
            last_end: Mutex::new(accept),
            wind_down: AtomicBool::new(false),
            parked: Mutex::new(None),
        }
    }

    /// The requests that were read to their HEADERS frame, for the record of the connection.
    pub fn served(&self) -> u64 {
        self.served.load(Ordering::Relaxed)
    }

    /// No request is open.
    pub fn idle(&self) -> bool {
        self.active.load(Ordering::Acquire) == 0
    }

    /// When the last request ended.
    pub fn last_end(&self) -> Instant {
        *lock(&self.last_end)
    }

    /// The connection is to be wound down: no more requests are taken.
    pub fn wind_down(&self) {
        self.wind_down.store(true, Ordering::Release);
        self.wake();
    }

    pub fn winding_down(&self) -> bool {
        self.wind_down.load(Ordering::Acquire)
    }

    pub fn park(&self, waker: &Waker) {
        *lock(&self.parked) = Some(waker.clone());
    }

    fn wake(&self) {
        let waker = lock(&self.parked).take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// A request that is open: it is dropped with its response, or with the task of the stream if that ends without one.
pub struct Guard {
    link: Arc<Link>,
}

impl Guard {
    /// The stream that the connection took as its `n`th is open from now on, and the connection is wound down if it has
    /// served enough (`keepalive_requests` and `keepalive_time` are a measure: the streams that were taken together
    /// with this one are served).
    pub fn enter(link: &Arc<Link>, n: u64) -> Guard {
        let (life, cfg) = (&link.life, &link.session.ctx.setup.cfg);
        life.active.fetch_add(1, Ordering::AcqRel);
        if n >= u64::try_from(cfg.keepalive_requests).unwrap_or(u64::MAX)
            || link.session.accept.elapsed() >= cfg.keepalive_time
            || cfg.keepalive_timeout.is_zero()
        {
            life.wind_down();
        }
        Guard { link: link.clone() }
    }

    /// A second guard for the same request, for the time that the client takes the end of the response in.
    pub fn again(&self) -> Guard {
        self.link.life.active.fetch_add(1, Ordering::AcqRel);
        Guard {
            link: self.link.clone(),
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        // The time comes first, so that a connection that sees no request open sees when the last one ended.
        *lock(&self.link.life.last_end) = Instant::now();
        self.link.life.active.fetch_sub(1, Ordering::AcqRel);
        self.link.life.wake();
    }
}

impl Progress for Guard {}
