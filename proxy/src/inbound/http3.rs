//! HTTP/3 over QUIC, for a TLS listener that has `http3` in its settings: the UDP socket of the listener with its
//! endpoint of quinn and the decision about each connection attempt (`accept`), the way the tasks of quinn run in the
//! main loop (`runtime`), and a connection from its handshake to its close (`drive`).
//!
//! A connection takes the same permit of `max_conns` as one of TCP and the setup that is current when it starts. It
//! carries no request yet: the proxy does not read the streams that a client opens, and sends nothing but what the
//! handshake and the closing need. The proxy therefore does not tell the clients of TCP that it speaks HTTP/3 (no
//! `Alt-Svc` field is sent). The time that a client may have the connection open without anything on it is the
//! `idle_timeout_ms` of the listener, and the windows are bounded by what `http3` gives, so a client that opens
//! streams and writes to them holds no more than those windows.
//!
//! quinn's tasks run on the same thread as the main loop, in the process of the proxy. A panic of one of them while it
//! holds a lock of its endpoint ends the whole process: the destructor of quinn's driver takes the lock again, the
//! lock is poisoned, the second panic is raised while the first unwinds, and Rust aborts, with the connections of TCP
//! and with no line for the panic in the record. The proxy cannot prevent that. A panic that holds no lock is a line
//! in the record (see `runtime`).

mod accept;
mod drive;
mod runtime;

pub use accept::{Accepted, Arrival, Endpoints, Failure, Fault};
pub use drive::{failed, serve};
pub use runtime::{Spawner, Tasks, panicked, runtime};
