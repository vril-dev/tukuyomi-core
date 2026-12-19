//! What a server keeps through every reading of the configuration: the number of requests that it has at the moment,
//! whether an operator drained it, and the weight that an operator set for it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use super::operate::Weight;

/// What a server keeps whatever else changes between two readings of the configuration. The server of a group and the
/// server of the group that replaces it have the same one (see `Server::follow`), so a request that began under the
/// old configuration and ends under the new one is counted down where it was counted up, and a server that is drained
/// stays drained. It is gone with the process: nothing of it is written anywhere.
#[derive(Default)]
pub(super) struct Lasting {
    /// The requests that the server has, from when it was chosen for them until their answers are over.
    in_use: AtomicU64,
    /// An operator drained the server: it is chosen for no new request.
    drained: AtomicBool,
    /// The weight an operator set, 1 to 100; 0: none is set.
    weight: AtomicU8,
}

impl Lasting {
    pub(super) fn in_use(&self) -> u64 {
        self.in_use.load(Ordering::Relaxed)
    }

    pub(super) fn drained(&self) -> bool {
        self.drained.load(Ordering::Relaxed)
    }

    pub(super) fn set_drained(&self, drained: bool) {
        self.drained.store(drained, Ordering::Relaxed);
    }

    /// The weight that an operator set, if one did.
    pub(super) fn weight(&self) -> Option<Weight> {
        Weight::new(u64::from(self.weight.load(Ordering::Relaxed)))
    }

    /// Sets the weight of an operator, or takes it away (`None`). Whether it is another than it was.
    pub(super) fn set_weight(&self, weight: Option<Weight>) -> bool {
        let new = weight.map_or(0, Weight::get);
        self.weight.swap(new, Ordering::Relaxed) != new
    }
}

/// A request that a server has: counted up when this is made, and counted down when it is dropped, however that comes
/// about. Each is made once and dropped once, so the count is the number of those that are alive and cannot go below
/// 0.
pub(in crate::gateway::forward) struct InUse(Arc<Lasting>);

impl InUse {
    pub(super) fn new(lasting: &Arc<Lasting>) -> InUse {
        lasting.in_use.fetch_add(1, Ordering::Relaxed);
        InUse(Arc::clone(lasting))
    }
}

impl Drop for InUse {
    fn drop(&mut self) {
        self.0.in_use.fetch_sub(1, Ordering::Relaxed);
    }
}
