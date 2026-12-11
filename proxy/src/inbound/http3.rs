//! HTTP/3 over QUIC, for a TLS listener that has `http3` in its settings: the UDP socket of the listener with its
//! endpoint of quinn and the decision about each connection attempt (`accept`), the way the tasks of quinn run in the
//! main loop (`runtime`), and a connection from its handshake to its close (`drive`). What goes over the streams is
//! read and written by `wire` (the frames and the field sections), the streams that carry no request are `control`,
//! and a request is a task of its own: its head is checked by `request`, its body is `body`, and its response is
//! written by `respond` (the task is `stream`). A WebSocket that a client opens with an extended CONNECT is a request
//! too, and its task goes on as the tunnel (see `stream`).
//!
//! A connection takes the same permit of `max_conns` as one of TCP and the setup that is current when it starts. The
//! responses of the listener, over TCP and over QUIC alike, have an `Alt-Svc` field that offers HTTP/3 at the port of
//! the listener, except the answers that are written as bytes to refuse a head and the streams that hyper and h2
//! refuse before the service (see `session`). The time that a client may have the connection open without anything on
//! it is the `idle_timeout_ms` of the listener, and the windows are bounded by what `http3` gives, so a client that
//! opens streams and writes to them holds no more than those windows. A connection that the proxy winds down (see
//! `drive`) is sent a GOAWAY frame if a request is open on it, and is closed when the requests have been served and
//! the client has taken their responses in. That is so for the stop and for a listener that leaves the configuration
//! too: the endpoint is kept until its connections are over, and turns new attempts away (see `accept`). A request
//! that has no answer when the stop has waited for `stop_wait` is dropped with its connection, and so is a tunnel.
//!
//! quinn's tasks run on the same thread as the main loop, in the process of the proxy. A panic of one of them while it
//! holds a lock of its endpoint ends the whole process: the destructor of quinn's driver takes the lock again, the
//! lock is poisoned, the second panic is raised while the first unwinds, and Rust aborts, with the connections of TCP
//! and with no line for the panic in the record. The proxy cannot prevent that. A panic that holds no lock is a line
//! in the record (see `runtime`).

mod accept;
mod body;
mod control;
mod drive;
mod request;
mod respond;
mod runtime;
mod stream;
mod wire;

pub use accept::{Accepted, Arrival, Endpoints, Failure, Fault};
pub(super) use body::H3Body;
pub use drive::{failed, serve};
pub use runtime::{Spawner, Tasks, panicked, runtime};
