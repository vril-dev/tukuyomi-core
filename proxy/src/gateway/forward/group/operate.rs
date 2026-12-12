//! What an operator does to a server of a running group: drains it or takes the drain away, sets the weight it is
//! chosen by or takes that away, or clears the failures that leave it out. The server is named by the group, its place
//! in the group and its address, and an operation is done only if the group has a server at that place with that
//! address, so that a name that meant another server by the time it arrives does not act on the wrong one.

use std::net::SocketAddr;

use super::{Group, Upstreams, canonical};

/// The least and the greatest weight that an operator may set: the range of the weight of a server in the
/// configuration.
const WEIGHTS: std::ops::RangeInclusive<u8> = 1..=100;

/// A weight that an operator sets for a server: 1 to 100.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Weight(u8);

impl Weight {
    /// The weight `number`, if it is 1 to 100.
    pub fn new(number: u64) -> Option<Weight> {
        u8::try_from(number)
            .ok()
            .filter(|weight| WEIGHTS.contains(weight))
            .map(Weight)
    }

    pub fn get(self) -> u8 {
        self.0
    }
}

/// What is done to a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Drains the server (`true`: it is chosen for no new request), or takes the drain away.
    Drain(bool),
    /// Sets the weight that replaces the one of the configuration, or takes it away (`None`).
    Weight(Option<Weight>),
    /// Clears the failures that count against the server, and its time of being left out.
    Clear,
}

/// Why an operation found no server to act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    /// The configuration has no group of the name.
    Group,
    /// The group has no server at that place with that address.
    Server,
}

impl Upstreams {
    /// Does `change` to the server at `index` of the group called `name`, if the server is at `address`. The way to
    /// the admin process is not a group of the configuration, so it is not found by any name.
    pub fn operate(
        &self,
        name: &str,
        index: usize,
        address: SocketAddr,
        change: Change,
    ) -> Result<(), Missing> {
        self.named(name)
            .ok_or(Missing::Group)?
            .operate(index, address, change)
    }
}

impl Group {
    fn operate(&self, index: usize, address: SocketAddr, change: Change) -> Result<(), Missing> {
        let server = self
            .servers
            .get(index)
            .filter(|server| canonical(server.address()) == address)
            .ok_or(Missing::Server)?;
        match change {
            Change::Drain(on) => server.set_drained(on),
            Change::Weight(weight) => {
                // The numbers of the choice were built with the weights that are gone: they begin again.
                if server.set_weight_override(weight) {
                    self.turn.reset();
                }
            }
            Change::Clear => server.clear_failures(),
        }
        Ok(())
    }
}
