//! The conversation between the admin process and a command that a socket unit of systemd starts for it. The admin
//! process has no way out of the host and holds no key and no URL, so the work that needs them (the issue of a
//! certificate, the fetch of a list) is done by a command in a unit of its own, and the admin process only asks for it.
//! The socket unit has `Accept=yes`: for each connection systemd starts one instance of a service whose standard input,
//! output and error are that connection, and the instance ends when the command ends (see `docs/build`).
//!
//! The request is one line of ASCII, ended by a line feed, of at most 128 bytes with it, and for a list also the list.
//! It has a fixed small grammar and names no path, no URL and no host:
//! - `issue <version>`: the version is 64 lowercase hexadecimal digits, the name of a version of the managed store
//!   (`acme renew <config> <version>`);
//! - `fetch`: the list from the one address that the configuration names (`reputation fetch <config>`);
//! - `import <length>` and `import <length> force`: the `length` bytes that follow the line are a list, which is checked
//!   against the list in use unless `force` is there (`reputation import <config> <file>`). The length is a decimal
//!   number of 1 to 8 MiB, written without a sign or a leading zero.
//!
//! The command is started with the argument `serve` (`acme serve <config>`, `reputation serve <config>`), never by a
//! guess about its standard input. It takes the request within 5 seconds, and the body of a list within 30 more, and
//! refuses what is not one of the requests that it takes; a client that connects and says nothing, or says it slowly,
//! does not hold the unit. It checks everything of the request again itself, as when it is run by hand. The answer is
//! what the command writes then, on its standard output and standard error alike, and a last line, `exit 0`, `exit 1`
//! or `exit 2`, the exit code of the command as the other commands give it (0 done, 1 failed, 2 a wrong request or
//! configuration). The exit code of a service does not come back through the connection, so that line is the only
//! word of how it ended: an answer that does not end with it is a failure.
//!
//! The admin process reads the answer with limits (`ask`), for what answers at the socket may be a process that is not
//! the command: at most 64 KiB, 256 lines of 1 KiB each, every byte of a line from 0x20 to 0x7e. It tells the unit that
//! the request is over by shutting the connection down for writing, and waits for the answer within the time that its
//! caller gives.

mod ask;
mod serve;

pub use ask::ask;
pub use serve::{Allowed, both, end, receive};

use crate::policy::reputation::MAX_BYTES as LIST_MAX;
use crate::rules::bundle::{Fingerprint, hex};

/// The longest line of a request in bytes, its line feed included.
pub const LINE_MAX: usize = 128;

/// What a request asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// The certificates with `acme` of the version of this name.
    Issue([u8; 32]),
    /// The list of the reputation store, fetched.
    Fetch,
    /// A list of `length` bytes that follow the line, put in; with `force` it is not held against the list in use.
    Import { length: usize, force: bool },
}

impl Request {
    /// The line of the request, with its line feed.
    pub fn line(&self) -> String {
        match self {
            Request::Issue(version) => format!("issue {}\n", hex(version)),
            Request::Fetch => "fetch\n".to_owned(),
            Request::Import {
                length,
                force: false,
            } => format!("import {length}\n"),
            Request::Import {
                length,
                force: true,
            } => format!("import {length} force\n"),
        }
    }

    /// The request that `line`, without its line feed, is; none for anything else, which is every line that `line`
    /// does not write.
    fn parse(line: &[u8]) -> Option<Request> {
        if let Some(version) = line.strip_prefix(b"issue ") {
            return Fingerprint::from_hex(version).map(|name| Request::Issue(name.bytes()));
        }
        if line == b"fetch" {
            return Some(Request::Fetch);
        }
        let rest = line.strip_prefix(b"import ")?;
        let (digits, force) = match rest.strip_suffix(b" force") {
            Some(digits) => (digits, true),
            None => (rest, false),
        };
        if digits.is_empty()
            || digits.len() > 7
            || digits[0] == b'0'
            || !digits.iter().all(u8::is_ascii_digit)
        {
            return None;
        }
        let length: usize = std::str::from_utf8(digits).ok()?.parse().ok()?;
        (1..=LIST_MAX)
            .contains(&length)
            .then_some(Request::Import { length, force })
    }
}

#[cfg(test)]
mod tests;
