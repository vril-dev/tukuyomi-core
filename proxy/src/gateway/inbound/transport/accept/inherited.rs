//! The sockets that the service manager passes, matched with the listeners of the configuration: each listener has
//! exactly one socket, found by the address it is bound to, and no socket is left over. An address is the same only
//! when its IP address and port are equal as written (see `config::listeners`: `[::ffff:127.0.0.1]` is not
//! `127.0.0.1`, and `0.0.0.0` is not `[::]`), so a socket that is bound wider than the listener, or on another family,
//! does not match. The scope of an IPv6 address is not compared: the configuration cannot write one.

use std::fmt;
use std::net::{SocketAddr, TcpListener};

/// Sockets that were passed, each with the address it is bound to.
pub type Sockets = Vec<(SocketAddr, TcpListener)>;

/// Why the sockets do not match the listeners. The first fault found, in this order: an address that two sockets
/// have, a socket whose address is no listener's, a listener that has no socket.
#[derive(Debug, PartialEq, Eq)]
pub enum Mismatch {
    Twice(SocketAddr),
    Unknown(SocketAddr),
    Missing(SocketAddr),
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Mismatch::Twice(address) => write!(f, "two passed sockets are bound to {address}"),
            Mismatch::Unknown(address) => {
                write!(
                    f,
                    "a passed socket is bound to {address}, which no listener has"
                )
            }
            Mismatch::Missing(address) => {
                write!(f, "the listener {address} has no passed socket")
            }
        }
    }
}

fn same(a: SocketAddr, b: SocketAddr) -> bool {
    a.ip() == b.ip() && a.port() == b.port()
}

/// The sockets in the order of `listeners`, each with the address that the configuration writes for it.
pub fn match_listeners(listeners: &[SocketAddr], passed: Sockets) -> Result<Sockets, Mismatch> {
    for (at, (address, _)) in passed.iter().enumerate() {
        if passed[at + 1..]
            .iter()
            .any(|(other, _)| same(*address, *other))
        {
            return Err(Mismatch::Twice(*address));
        }
        if !listeners.iter().any(|listener| same(*listener, *address)) {
            return Err(Mismatch::Unknown(*address));
        }
    }
    let mut passed: Vec<Option<(SocketAddr, TcpListener)>> = passed.into_iter().map(Some).collect();
    let mut matched = Vec::with_capacity(listeners.len());
    for listener in listeners {
        let found = passed
            .iter_mut()
            .find(|slot| {
                slot.as_ref()
                    .is_some_and(|(address, _)| same(*listener, *address))
            })
            .and_then(Option::take);
        match found {
            Some((_, socket)) => matched.push((*listener, socket)),
            None => return Err(Mismatch::Missing(*listener)),
        }
    }
    Ok(matched)
}

#[cfg(test)]
mod tests;
