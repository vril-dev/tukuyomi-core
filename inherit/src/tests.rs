use std::ffi::OsString;
use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, MutexGuard, PoisonError};

use socket2::{Domain, Socket, Type};

use super::*;

/// The tests that open descriptors run one at a time, so that a number that one of them closed is not taken by
/// another.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn alone() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a refusal of a descriptor is, made from its number.
type Refusal = fn(RawFd) -> Error;

const CLOEXEC: u64 = 0o2_000_000;
const NONBLOCK: u64 = 0o4_000;

fn read(pid: Option<&str>, fds: Option<&str>, limit: usize) -> Result<Wish, Error> {
    let (pid, fds) = (pid.map(OsString::from), fds.map(OsString::from));
    wish(pid.as_deref(), fds.as_deref(), 4242, limit)
}

fn open(fd: RawFd) -> bool {
    fs::read_link(format!("/proc/self/fd/{fd}")).is_ok()
}

/// The flags line of `fdinfo`, in octal.
fn flags(fd: RawFd) -> u64 {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
    let line = info
        .lines()
        .find_map(|line| line.strip_prefix("flags:"))
        .unwrap();
    u64::from_str_radix(line.trim(), 8).unwrap()
}

/// A socket of the type stream, as the service manager has it before it passes it: close-on-exec is cleared. The
/// number is the caller's, and `adopt` makes the owner of it.
fn stream(address: &str, listen: bool) -> (RawFd, SocketAddr) {
    let address: SocketAddr = address.parse().unwrap();
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, None).unwrap();
    socket.bind(&address.into()).unwrap();
    if listen {
        socket.listen(16).unwrap();
    }
    socket.set_cloexec(false).unwrap();
    let local = socket.local_addr().unwrap().as_socket().unwrap();
    (OwnedFd::from(socket).into_raw_fd(), local)
}

#[test]
fn nothing_is_passed_to_a_process_without_the_two_variables_or_with_the_pid_of_another() {
    assert_eq!(read(None, None, 8), Ok(Wish::Nothing));
    assert_eq!(read(None, Some("2"), 8), Ok(Wish::Nothing));
    assert_eq!(read(Some("4243"), Some("2"), 8), Ok(Wish::Other));
    assert_eq!(read(Some("4242"), None, 8), Ok(Wish::Nothing));
    assert_eq!(read(Some("4242"), Some("0"), 8), Ok(Wish::Nothing));
}

#[test]
fn the_numbers_are_read_whole_and_the_count_is_within_the_limit() {
    assert_eq!(read(Some("4242"), Some("8"), 8), Ok(Wish::Sockets(8)));
    assert_eq!(
        read(Some("4242"), Some("9"), 8),
        Err(Error::TooMany {
            passed: 9,
            limit: 8
        })
    );
    for bad in ["", " 1", "1 ", "+1", "-1", "1x", "0x1", "12345678901"] {
        assert_eq!(
            read(Some("4242"), Some(bad), 8),
            Err(Error::Environment("LISTEN_FDS")),
            "{bad:?}"
        );
    }
    assert_eq!(
        read(Some("abc"), Some("1"), 8),
        Err(Error::Environment("LISTEN_PID"))
    );
    // The largest value of ten digits does not overflow on the way to the comparison.
    assert_eq!(
        read(Some("4242"), Some("9999999999"), 8),
        Err(Error::TooMany {
            passed: 9_999_999_999,
            limit: 8
        })
    );
}

#[test]
fn a_second_take_is_refused() {
    let flag = AtomicBool::new(false);
    assert_eq!(once(&flag), Ok(()));
    assert_eq!(once(&flag), Err(Error::Taken));
}

#[test]
fn a_listening_socket_is_taken_close_on_exec_and_non_blocking_with_its_address() {
    let _alone = alone();
    let (first, first_address) = stream("127.0.0.1:0", true);
    let (second, second_address) = stream("[::1]:0", true);
    assert_eq!(flags(first) & (CLOEXEC | NONBLOCK), 0);
    let taken = adopt(&[first, second]).unwrap();
    assert_eq!(taken[0].0, first_address);
    assert_eq!(taken[1].0, second_address);
    for fd in [first, second] {
        // The number stays, and it is the listener that owns it.
        assert_eq!(flags(fd) & CLOEXEC, CLOEXEC, "descriptor {fd}");
        assert_eq!(flags(fd) & NONBLOCK, NONBLOCK, "descriptor {fd}");
    }
    drop(taken);
    assert!(!open(first) && !open(second));
}

#[test]
fn what_is_not_a_listening_tcp_socket_is_refused_and_every_descriptor_is_closed() {
    let _alone = alone();
    let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peers = Vec::new();
    // A fresh descriptor of the kind, and the refusal that it gets.
    let mut make = |kind: usize| -> (RawFd, Refusal) {
        match kind {
            0 => (
                OwnedFd::from(UdpSocket::bind("127.0.0.1:0").unwrap()).into_raw_fd(),
                Error::NotTcp,
            ),
            1 => {
                let (unix, peer) = UnixStream::pair().unwrap();
                peers.push(peer);
                (OwnedFd::from(unix).into_raw_fd(), Error::NotInet)
            }
            2 => (stream("127.0.0.1:0", false).0, Error::NotListening),
            _ => (
                OwnedFd::from(std::net::TcpStream::connect(target.local_addr().unwrap()).unwrap())
                    .into_raw_fd(),
                Error::NotListening,
            ),
        }
    };
    for kind in 0..4 {
        // The good descriptor is first, and then second, so that the refusal is seen to close it either way.
        for bad_first in [false, true] {
            let (good, _) = stream("127.0.0.1:0", true);
            let (fd, refusal) = make(kind);
            let numbers = if bad_first { [fd, good] } else { [good, fd] };
            assert_eq!(
                adopt(&numbers).map(drop),
                Err(refusal(fd)),
                "descriptor {fd}"
            );
            assert!(
                !open(good) && !open(fd),
                "descriptor {fd} is closed with the other"
            );
        }
    }
}

#[test]
fn a_number_that_is_not_open_or_not_a_socket_is_refused_before_any_descriptor_is_taken() {
    let _alone = alone();
    let (good, _) = stream("127.0.0.1:0", true);
    let (reader, _writer) = std::io::pipe().unwrap();
    let pipe = OwnedFd::from(reader).into_raw_fd();
    let closed = {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        socket.as_raw_fd()
    };
    assert_eq!(check(&[good, closed]), Err(Error::NotOpen(closed)));
    assert_eq!(check(&[pipe, good]), Err(Error::NotSocket(pipe)));
    assert_eq!(
        adopt(&[good, closed]).map(drop),
        Err(Error::NotOpen(closed))
    );
    assert_eq!(adopt(&[good, pipe]).map(drop), Err(Error::NotSocket(pipe)));
    // Nothing was taken, so `good` and the pipe are open and their flags are as they were passed.
    assert!(open(good) && open(pipe));
    assert_eq!(flags(good) & CLOEXEC, 0);
    assert_eq!(check(&[good]), Ok(()));
    assert_eq!(adopt(&[good]).map(|taken| taken.len()), Ok(1));
}
