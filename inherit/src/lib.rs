//! The listening sockets that the service manager passes to a service that has a socket unit (socket activation).
//!
//! The protocol is the one of `sd_listen_fds`: the manager sets `LISTEN_PID` to the process id of the service and
//! `LISTEN_FDS` to the number of sockets, which are the descriptors 3, 4 and on. `take` reads the two variables and
//! makes owners of those descriptors. It reads nothing else and removes nothing from the environment. `LISTEN_FDNAMES`
//! is not read (a socket is told by the address it is bound to), and the only child process of the proxy, the
//! inspector, is started with an empty environment.
//!
//! This is the one place in the Rust code of the proxy, the kernel and the shipper where a descriptor is made an owner
//! from its number, and so the only `unsafe` of that code. It is a crate of its own, so that every other crate keeps
//! `forbid(unsafe_code)`. The ModSecurity inspector (`inspector-modsecurity`) is another program and has `unsafe` of
//! its own for the calls into libmodsecurity and the sandbox: this is not the only `unsafe` of the product.
//!
//! A descriptor is taken only when its link in `/proc/self/fd` says it is a socket, and only once in the life of the
//! process. Every descriptor that is taken is checked before it is used: it is an IPv4 or IPv6 socket of the type
//! stream and the protocol TCP (a socket of another protocol, MPTCP included, is refused), and it is listening. It is
//! made close-on-exec in place (the number stays) and non-blocking. Any other descriptor is refused.
//!
//! A `LISTEN_PID` or a `LISTEN_FDS` that is not a number, a `LISTEN_FDS` above `limit`, and a number that is not open or
//! not a socket touch no descriptor and are told to the caller (`Passed::Invalid`): a caller that does not want
//! sockets goes on as it did before it read these variables. The process is to end after any other refusal, and every
//! descriptor that was to be taken is closed then. The service manager keeps its own descriptor of each socket, so
//! closing ours does not close a socket or drop a connection that waits at it.
#![deny(unsafe_code)]

use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};

use socket2::{Domain, Protocol, Socket, Type};

/// The number of the first descriptor that is passed (`SD_LISTEN_FDS_START`).
const FIRST_FD: RawFd = 3;
/// The most sockets that `take` takes, whatever limit it is given. The descriptor numbers are then small.
const MOST: usize = 64;
/// The most digits of `LISTEN_PID` and `LISTEN_FDS`: a process id and a count fit in them.
const MAX_DIGITS: usize = 10;

/// Set once the descriptors are taken.
static TAKEN: AtomicBool = AtomicBool::new(false);

/// What the environment of the process says about the sockets of the service manager.
#[derive(Debug)]
pub enum Passed {
    /// No `LISTEN_PID`, or `LISTEN_FDS` is 0 or not there: nothing is passed. No descriptor is touched.
    Nothing,
    /// `LISTEN_PID` is the process id of another process: what is passed is not for this one, and the descriptors are
    /// not touched.
    Other,
    /// `LISTEN_PID` or `LISTEN_FDS` cannot be read, says more sockets than the caller takes, or names a descriptor that
    /// is not open or not a socket. No descriptor is touched: a caller that does not want sockets can go on, as it
    /// does for a variable that it does not read.
    Invalid(Error),
    /// The descriptors that were passed, each with the address it is bound to, in the order of their numbers.
    Sockets(Vec<(SocketAddr, TcpListener)>),
}

/// Why the passed descriptors are refused. A descriptor is named by its number.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// `LISTEN_PID` or `LISTEN_FDS` is not a decimal number of at most ten digits.
    Environment(&'static str),
    /// `LISTEN_FDS` is more than the most the caller takes.
    TooMany { passed: usize, limit: usize },
    /// The descriptors were taken already by this process.
    Taken,
    /// `/proc/self/fd` cannot be read.
    Proc,
    /// The descriptor is not open.
    NotOpen(RawFd),
    /// The descriptor is open and is not a socket.
    NotSocket(RawFd),
    /// The descriptor is a socket that is not IPv4 or IPv6 (a Unix socket, say).
    NotInet(RawFd),
    /// The descriptor is an IP socket that is not a TCP stream socket (a UDP socket, say).
    NotTcp(RawFd),
    /// The descriptor is a TCP socket that is not listening (it is not bound, or only bound, or it is connected).
    NotListening(RawFd),
    /// A call on the descriptor failed.
    Call(RawFd, &'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Environment(name) => write!(f, "{name} is not a number"),
            Error::TooMany { passed, limit } => {
                write!(f, "{passed} sockets are passed, and the most is {limit}")
            }
            Error::Taken => f.write_str("the passed sockets were taken already"),
            Error::Proc => f.write_str("cannot read the open descriptors"),
            Error::NotOpen(fd) => write!(f, "descriptor {fd} is not open"),
            Error::NotSocket(fd) => write!(f, "descriptor {fd} is not a socket"),
            Error::NotInet(fd) => write!(f, "descriptor {fd} is not an IPv4 or IPv6 socket"),
            Error::NotTcp(fd) => write!(f, "descriptor {fd} is not a TCP stream socket"),
            Error::NotListening(fd) => write!(f, "descriptor {fd} is not a listening socket"),
            Error::Call(fd, call) => write!(f, "descriptor {fd}: {call} failed"),
        }
    }
}

/// What `LISTEN_PID` and `LISTEN_FDS` say, before any descriptor is looked at.
#[derive(Debug, PartialEq, Eq)]
enum Wish {
    Nothing,
    Other,
    /// This many sockets, from `FIRST_FD`.
    Sockets(usize),
}

/// Takes the sockets that the service manager passed to this process, if it passed any. At most `limit` are taken.
/// An `Err` is a refusal of a descriptor that was taken. Variables that cannot be read, and numbers that are not open
/// or not sockets, are `Ok` (`Passed::Invalid`), for nothing is touched then. This runs once: a second call that
/// takes sockets is refused.
///
/// The caller must not have made a socket of its own before it calls. The passed descriptors are open from the start
/// of the process, so a socket that the process opens itself gets a number above them. Only a `LISTEN_FDS` that is
/// larger than what was really passed could reach such a socket, and `take` would then take it for a passed one.
///
/// The one call of the proxy (`run::start::start`) holds this. Before it, the process has only the descriptors 0 to 2
/// and the passed ones. `main` reads the arguments, starts the logger thread, which writes to standard error and opens
/// no file (the record file is attached later), and installs the panic hook. `start` only looks at its arguments. The
/// dynamic loader and the start of the runtime open a few files (the libraries, `/proc/self/maps`) and close them
/// before `main` runs. A trace of a start shows no other `openat`, `socket`, `pipe2` or `epoll_create1` call before
/// the first read of `/proc/self/fd/3`.
pub fn take(limit: usize) -> Result<Passed, Error> {
    let limit = limit.min(MOST);
    let pid = std::env::var_os("LISTEN_PID");
    let fds = std::env::var_os("LISTEN_FDS");
    let count = match wish(pid.as_deref(), fds.as_deref(), std::process::id(), limit) {
        Ok(Wish::Nothing) => return Ok(Passed::Nothing),
        Ok(Wish::Other) => return Ok(Passed::Other),
        Ok(Wish::Sockets(count)) => count,
        Err(why) => return Ok(Passed::Invalid(why)),
    };
    // `count` is at most `MOST`, so the numbers cannot overflow.
    let numbers: Vec<RawFd> = (FIRST_FD..).take(count).collect();
    if let Err(why) = check(&numbers) {
        return Ok(Passed::Invalid(why));
    }
    once(&TAKEN)?;
    adopt(&numbers).map(Passed::Sockets)
}

/// Lets the first call through and refuses every later one.
fn once(flag: &AtomicBool) -> Result<(), Error> {
    if flag.swap(true, Ordering::SeqCst) {
        return Err(Error::Taken);
    }
    Ok(())
}

/// The meaning of the two variables for the process `own`. A variable that is there is read whole: digits only, none
/// of a sign or a space, so that a value is one way only.
fn wish(pid: Option<&OsStr>, fds: Option<&OsStr>, own: u32, limit: usize) -> Result<Wish, Error> {
    let Some(pid) = pid else {
        return Ok(Wish::Nothing);
    };
    let pid = number(pid).ok_or(Error::Environment("LISTEN_PID"))?;
    if pid != u64::from(own) {
        return Ok(Wish::Other);
    }
    let Some(fds) = fds else {
        return Ok(Wish::Nothing);
    };
    let passed = number(fds).ok_or(Error::Environment("LISTEN_FDS"))?;
    let passed = usize::try_from(passed).unwrap_or(usize::MAX);
    match passed {
        0 => Ok(Wish::Nothing),
        passed if passed > limit => Err(Error::TooMany { passed, limit }),
        passed => Ok(Wish::Sockets(passed)),
    }
}

/// `text` as a decimal number of at most `MAX_DIGITS` digits.
fn number(text: &OsStr) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_DIGITS || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

/// Reads the link of each of `numbers` in `/proc/self/fd`: each has to be open and to be a socket. Nothing is made an
/// owner or closed here.
fn check(numbers: &[RawFd]) -> Result<(), Error> {
    for &fd in numbers {
        match fs::read_link(format!("/proc/self/fd/{fd}")) {
            Ok(target) if target.as_os_str().as_bytes().starts_with(b"socket:[") => {}
            Ok(_) => return Err(Error::NotSocket(fd)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::NotOpen(fd)),
            Err(_) => return Err(Error::Proc),
        }
    }
    Ok(())
}

/// Makes owners of the descriptors `numbers`, which are all different, checks and prepares each, and returns them as
/// listeners. A refusal after `check` closes all of them. This is the one function of the crate that is allowed
/// `unsafe`.
#[allow(unsafe_code)]
fn adopt(numbers: &[RawFd]) -> Result<Vec<(SocketAddr, TcpListener)>, Error> {
    // Nothing is made an owner before every descriptor is known to be open and to be a socket.
    check(numbers)?;
    let owners: Vec<OwnedFd> = numbers
        .iter()
        // SAFETY: `check` read the link of every one of these numbers, so each is an open descriptor. `take`
        // runs this once in the life of the process and its caller has opened no descriptor of its own, so nothing
        // else owns a descriptor of these numbers, and no number is made an owner twice (they are all different).
        .map(|&fd| unsafe { OwnedFd::from_raw_fd(fd) })
        .collect();
    numbers
        .iter()
        .zip(owners)
        .map(|(&fd, owner)| prepare(fd, owner))
        .collect()
}

/// Checks that `owner` is a listening TCP socket of IPv4 or IPv6, makes it close-on-exec and non-blocking, and gives
/// it with the address it is bound to.
fn prepare(fd: RawFd, owner: OwnedFd) -> Result<(SocketAddr, TcpListener), Error> {
    let socket = Socket::from(owner);
    let call = |call: &'static str| move |_: io::Error| Error::Call(fd, call);
    let domain = socket.domain().map_err(call("SO_DOMAIN"))?;
    if domain != Domain::IPV4 && domain != Domain::IPV6 {
        return Err(Error::NotInet(fd));
    }
    let tcp = socket.r#type().map_err(call("SO_TYPE"))? == Type::STREAM
        && socket.protocol().map_err(call("SO_PROTOCOL"))? == Some(Protocol::TCP);
    if !tcp {
        return Err(Error::NotTcp(fd));
    }
    if !socket.is_listener().map_err(call("SO_ACCEPTCONN"))? {
        return Err(Error::NotListening(fd));
    }
    let address = socket
        .local_addr()
        .map_err(call("getsockname"))?
        .as_socket()
        .ok_or(Error::NotInet(fd))?;
    socket.set_cloexec(true).map_err(call("close-on-exec"))?;
    socket.set_nonblocking(true).map_err(call("non-blocking"))?;
    Ok((address, TcpListener::from(socket)))
}

#[cfg(test)]
mod tests;
