//! The HTTP/2 side of a connection, for a TLS listener that has `http2` in its settings and a client that chose
//! `h2` in the handshake: a look at the frames that gives the preface and the header blocks a time (`frames`), and the
//! connection with its streams (`drive`). The head of every stream is made as the head of an HTTP/1.1 request by
//! `head::fields`.

mod drive;
mod frames;

pub(super) use drive::run;
