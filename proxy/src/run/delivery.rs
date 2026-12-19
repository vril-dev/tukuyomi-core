//! What the processes that send to the outside share: the files that hold a URL and a key, the address that a
//! URL is sent to, and one HTTPS exchange to that address. The sender is the notification process (`notifications`),
//! and the parts here are made so that a command that fetches a list can use them too (`feed` is that command's GET).
//!
//! The URL and the key are secrets. A refusal says which of the parts is unusable and nothing of what is in it, and
//! no type here shows a URL, a host, a key, a signature or a word that the other end sent, not even by `Debug`.
//!
//! One attempt is one connection, checked before it is made: `files` reads the secrets, `endpoint` turns the URL into
//! an address that is good to connect to (the name is looked up once, and every address that comes back has to be one
//! that is reachable from the outside), and `https` sends one request to that address, checked against the name of
//! the URL, and reads the head of the answer (a GET reads the whole body of it, which is a list that has to be whole).
//! The three do not know what is sent.

mod endpoint;
mod feed;
mod files;
mod https;
pub(super) mod notifications;

/// What the command that fetches the list of the reputation store uses: the fetch.
pub(crate) use feed::fetch;
/// What the admin process reads of the notification process: its state, and nothing else of what is here.
pub(crate) use notifications::snapshot;

/// Why an attempt did not deliver, by its kind only. The kinds are the `last_result` words of the state file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// The name of the URL could not be looked up (or the one slot for a lookup was taken).
    Dns,
    /// An address of the name, or the URL itself, is one that is not sent to, or the name has too many addresses.
    Address,
    /// The connection to the address was not made, or it was closed, reset or broken in the handshake or before the
    /// head of the answer was whole.
    Connect,
    /// The certificate did not fit the name, the protocol or the TLS did not fit, or the TLS failed in the middle of the
    /// answer.
    Tls,
    /// A time that the attempt has was used up.
    Timeout,
    /// The final answer was not a 2xx (for a GET, not the 200 that is read): its status.
    Http(u16),
    /// The answer is not one that is accepted: a head that is broken or too large, a 1xx or a status past 599; for a
    /// GET also a head or a body that is not whole (see `https`).
    InvalidResponse,
    /// Something of this process: no random number, no clock, no body to send.
    Local,
}

impl Fault {
    /// The word of the kind: the `last_result` of the state file.
    fn word(self) -> &'static str {
        match self {
            Fault::Dns => "dns",
            Fault::Address => "address",
            Fault::Connect => "connect",
            Fault::Tls => "tls",
            Fault::Timeout => "timeout",
            Fault::Http(_) => "http",
            Fault::InvalidResponse => "invalid_response",
            Fault::Local => "local",
        }
    }
}
