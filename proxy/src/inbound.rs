//! The front of the proxy, in folders by what they do: `transport` has the bytes of a connection (the accept side, TLS
//! and the guards of the stream), `http1`, `http2` and `http3` have the protocols a request can arrive in (`http3`, on
//! the UDP side of a TLS listener, only takes the connections so far), and this folder has what a connection and a
//! request are, whichever protocol they came in: the connection (`session`), the request
//! (`conn`, with its part `conn::represent`, `head`, `upload`) and its answers (`answer`). The answer to the challenge
//! of the CA that issues the certificates with `acme` is made here too (`challenge`), for the plain and the redirecting
//! listeners.

mod answer;
pub mod challenge;
pub mod conn;
pub mod head;
pub mod http1;
pub mod http2;
pub mod http3;
pub mod session;
pub mod transport;
pub mod upload;
