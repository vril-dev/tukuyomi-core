//! The bytes of a client connection: the accept side, the header of the PROXY protocol, TLS, and the guards of the
//! stream.

pub mod accept;
pub mod io;
pub mod proxy_protocol;
pub mod tls;
