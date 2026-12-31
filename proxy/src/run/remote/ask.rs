//! The side of the admin process (see the module above): the connection to the socket of the unit, the request, and the
//! answer read within its limits.
//!
//! The connect of std has no time limit: on a socket whose queue of connections is full it waits until the other end has
//! taken the others. So the connect is made by tokio, which never waits there, and is given 5 seconds in any case; the
//! socket then goes on as a blocking std socket. A runtime of its own is made for each connect and ends with it, as the
//! client of the control socket does (`admin::waf::control`): the callers run on a thread of their own, where a runtime
//! can be driven and dropped.
//!
//! What a refusal to connect says is told by its kind only: no socket there (the unit is not installed or not started,
//! or systemd has closed the socket, as it does for a unit whose start limit was hit), a socket that this user may not
//! use, a unit that turned the connection away before it said anything (another run holds it, `MaxConnections=1`, or
//! the start limit), no answer in time, and an answer that is not whole or not of the form below.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use tokio::runtime::Builder;
use tokio::time::timeout;

use super::Request;

/// The time of the connect.
const CONNECT_WAIT: Duration = Duration::from_secs(5);
/// The most bytes of an answer.
const ANSWER_MAX: usize = 64 * 1024;
/// The most lines of an answer, the last one included.
const LINES_MAX: usize = 256;
/// The longest line of an answer in bytes, without its line feed.
const LINE_LEN: usize = 1024;

/// Why there is no answer, by its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// No unit listens at the path.
    Missing,
    /// This user may not use the socket.
    Denied,
    /// The unit took the connection and closed it before it said anything.
    Busy,
    /// The time was used up.
    Timeout,
    /// The answer is not whole, or is not of the form.
    Cut,
}

impl Fault {
    /// The fixed word of the kind.
    pub fn word(self) -> &'static str {
        match self {
            Fault::Missing => "missing",
            Fault::Denied => "denied",
            Fault::Busy => "busy",
            Fault::Timeout => "timeout",
            Fault::Cut => "cut",
        }
    }
}

/// An answer that ended with its last line: the lines before it, and the code that it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub lines: Vec<String>,
    pub code: u8,
}

/// The connection to `path`, made within the time of a connect.
fn connect(path: &Path) -> Result<UnixStream, Fault> {
    let runtime = Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| Fault::Missing)?;
    runtime.block_on(async {
        let sock = match timeout(CONNECT_WAIT, tokio::net::UnixStream::connect(path)).await {
            Ok(Ok(sock)) => sock,
            Ok(Err(e)) => return Err(refusal(&e)),
            Err(_) => return Err(Fault::Timeout),
        };
        let sock = sock.into_std().map_err(|_| Fault::Missing)?;
        sock.set_nonblocking(false).map_err(|_| Fault::Missing)?;
        Ok(sock)
    })
}

fn refusal(e: &io::Error) -> Fault {
    match e.kind() {
        io::ErrorKind::PermissionDenied => Fault::Denied,
        _ => Fault::Missing,
    }
}

/// Whether the other end hung up on us.
fn hung_up(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
    )
}

/// Asks the unit at `path` for `request` (and `body`, which the import of a list has) and reads its answer, all within
/// `wait` after the connect.
pub fn ask(path: &Path, request: &Request, body: &[u8], wait: Duration) -> Result<Reply, Fault> {
    let mut sock = connect(path)?;
    let by = Instant::now().checked_add(wait).ok_or(Fault::Timeout)?;
    // A unit that turns the request away may hang up before the body is written; what it said is read all the same.
    write(&mut sock, request, body, by)?;
    let _ = sock.shutdown(Shutdown::Write);
    let heard = hear(&mut sock, by)?;
    parse(&heard)
}

/// Writes the line and the body within the time `by`. A hang-up is not a fault here: the answer is read next.
fn write(sock: &mut UnixStream, request: &Request, body: &[u8], by: Instant) -> Result<(), Fault> {
    for part in [request.line().as_bytes(), body] {
        let mut left = part;
        while !left.is_empty() {
            let time = by.saturating_duration_since(Instant::now());
            if time.is_zero() || sock.set_write_timeout(Some(time)).is_err() {
                return Err(Fault::Timeout);
            }
            match sock.write(left) {
                Ok(0) => return Ok(()),
                Ok(n) => left = &left[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if hung_up(&e) => return Ok(()),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(Fault::Timeout);
                }
                Err(_) => return Err(Fault::Cut),
            }
        }
    }
    Ok(())
}

/// Everything that the unit sends before it closes the connection, at most `ANSWER_MAX` bytes, within the time `by`.
fn hear(sock: &mut UnixStream, by: Instant) -> Result<Vec<u8>, Fault> {
    let mut heard = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let time = by.saturating_duration_since(Instant::now());
        if time.is_zero() || sock.set_read_timeout(Some(time)).is_err() {
            return Err(Fault::Timeout);
        }
        match sock.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => heard.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            // A reset after the last byte is the end of the answer; the form of what was heard says whether it is whole.
            Err(e) if hung_up(&e) => {
                if heard.is_empty() {
                    return Err(Fault::Busy);
                }
                break;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(Fault::Timeout);
            }
            Err(_) => return Err(Fault::Cut),
        }
        if heard.len() > ANSWER_MAX {
            return Err(Fault::Cut);
        }
    }
    if heard.is_empty() {
        return Err(Fault::Busy);
    }
    Ok(heard)
}

/// The lines of an answer, and the code of its last line. An answer is lines of printable ASCII, each ended by a line
/// feed, and the last one is `exit 0`, `exit 1` or `exit 2`.
pub(super) fn parse(heard: &[u8]) -> Result<Reply, Fault> {
    let text = heard.strip_suffix(b"\n").ok_or(Fault::Cut)?;
    let mut lines: Vec<&[u8]> = text.split(|b| *b == b'\n').collect();
    let last = lines.pop().ok_or(Fault::Cut)?;
    let code = match last {
        b"exit 0" => 0,
        b"exit 1" => 1,
        b"exit 2" => 2,
        _ => return Err(Fault::Cut),
    };
    if lines.len() >= LINES_MAX
        || lines
            .iter()
            .any(|line| line.len() > LINE_LEN || !line.iter().all(|b| (0x20..=0x7e).contains(b)))
    {
        return Err(Fault::Cut);
    }
    let lines = lines
        .iter()
        .map(|line| String::from_utf8_lossy(line).into_owned())
        .collect();
    Ok(Reply { lines, code })
}
