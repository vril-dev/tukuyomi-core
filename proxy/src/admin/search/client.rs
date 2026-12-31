//! The client of the socket of the search process (`records.search.socket`; `tukuyomi-records-ship search` is the
//! process, see `log::search` for the request and the answer). A search is a connection of its own: the request line
//! out, the answer in until the end of the stream, and the close.
//!
//! The connect has 2 s, and is made by tokio, which never waits on a socket whose queue of connections is full (it
//! is an error at once), and the socket then goes on as a blocking std socket, as in `waf::control`; a runtime of its
//! own is made for each connect and ends with it. The whole search has `SEARCH_WAIT` from the start of the connect,
//! which is less than the time an answer of the admin API has. The answer is read for at most `ANSWER_MAX` bytes and
//! all of it is checked (`answer::parse`). No socket, a socket that nobody answers at, a connection that is closed
//! without an answer, an answer that does not come in time and a failure to write the request are all the same to
//! the caller: the search process cannot be reached. An answer that is not the one of the search process (too long, or
//! not of the form) is told apart, for it is not a matter of the process being away.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tokio::runtime::Builder;
use tokio::time::timeout;

use crate::log::search::answer::{self, ANSWER_MAX};
use crate::log::search::{Failure, Page, Reply, Request};

/// The time to connect, and to write the request.
const CONNECT_WAIT: Duration = Duration::from_secs(2);
/// The time a search has from the start of the connect: the search process gives itself 22 s and writes the answer
/// within 5 s, and the answer of the admin API has 30 s.
pub const SEARCH_WAIT: Duration = Duration::from_secs(28);

/// How a search ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Searched {
    Page(Page),
    /// The search process answered that it did not search.
    Failed(Failure),
    /// The search process cannot be reached, or gave no answer.
    Unreachable,
    /// It answered, and what it sent is not an answer.
    Invalid,
}

/// The socket of the search process.
pub struct Client {
    path: PathBuf,
    wait: Duration,
}

impl Client {
    pub fn new(path: &Path) -> Client {
        Client {
            path: path.to_path_buf(),
            wait: SEARCH_WAIT,
        }
    }

    /// The connection to the socket, made within `CONNECT_WAIT`. None: it was not made.
    fn connect(&self) -> Option<UnixStream> {
        let runtime = Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .ok()?;
        runtime.block_on(async {
            let sock = timeout(CONNECT_WAIT, tokio::net::UnixStream::connect(&self.path))
                .await
                .ok()?
                .ok()?;
            let sock = sock.into_std().ok()?;
            sock.set_nonblocking(false).ok()?;
            Some(sock)
        })
    }

    /// Asks the search process for `request` and waits for its answer.
    pub fn search(&self, request: &Request) -> Searched {
        let Some(by) = Instant::now().checked_add(self.wait) else {
            return Searched::Unreachable;
        };
        let Some(mut sock) = self.connect() else {
            return Searched::Unreachable;
        };
        if sock.set_write_timeout(Some(CONNECT_WAIT)).is_err()
            || sock.write_all(request.to_line().as_bytes()).is_err()
        {
            return Searched::Unreachable;
        }
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let left = by.saturating_duration_since(Instant::now());
            if left.is_zero() || sock.set_read_timeout(Some(left)).is_err() {
                return Searched::Unreachable;
            }
            match sock.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => bytes.extend_from_slice(&chunk[..n]),
                Err(_) => return Searched::Unreachable,
            }
            if bytes.len() > ANSWER_MAX {
                return Searched::Invalid;
            }
        }
        if bytes.is_empty() {
            return Searched::Unreachable;
        }
        match answer::parse(&bytes) {
            Some(Reply::Page(page)) => Searched::Page(page),
            Some(Reply::Failed(failure)) => Searched::Failed(failure),
            None => Searched::Invalid,
        }
    }
}

#[cfg(test)]
mod tests;
