use super::*;
use crate::sandbox::set_no_new_privs;
use crate::sandbox::tests::in_a_process_of_one_thread;
use libc::{c_int, c_ulong};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;

/// `ok` when the call succeeded, else the text of its errno, which is read first, before anything else can change it.
/// A descriptor that a call made is left open: the child ends soon after.
fn outcome_of(result: c_long) -> String {
    if result < 0 {
        io::Error::last_os_error().to_string()
    } else {
        "ok".to_owned()
    }
}

fn socket(domain: c_int, kind: c_int, protocol: c_int) -> String {
    // SAFETY: `socket` takes plain integers.
    outcome_of(c_long::from(unsafe {
        libc::socket(domain, kind, protocol)
    }))
}

// The child process that has the filter and nothing else: every call that makes a socket is refused with the same
// errno, whatever it makes (TCP, UDP, a unix socket, MPTCP: the filter does not look at the arguments), and a socket
// pair that was made before is still read and written. Landlock is not on, so no other layer is behind a refusal.
#[test]
fn the_filter_refuses_the_calls_that_make_a_socket_and_leaves_a_pair_that_was_made_before() {
    const MPTCP: c_int = 262; // IPPROTO_MPTCP
    let (mut ours, mut theirs) = UnixStream::pair().unwrap();
    let (report, status) = in_a_process_of_one_thread(|| {
        if let Err(e) = set_no_new_privs().and_then(|()| install()) {
            return format!("install={e}");
        }
        let mut ends = [0 as c_int; 2];
        // Each call is turned into its text where it is made, because the next call changes the errno.
        // SAFETY: `ends` has room for the two descriptors that `socketpair` writes (none is written when it fails).
        let pair = outcome_of(c_long::from(unsafe {
            libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, ends.as_mut_ptr())
        }));
        // SAFETY: with a null pointer `io_uring_setup` fails at once without the filter, and with it is refused first.
        let ring = outcome_of(unsafe {
            libc::syscall(
                libc::SYS_io_uring_setup,
                1 as c_long,
                std::ptr::null_mut::<u8>(),
            )
        });
        let sockets = [
            ("unix", socket(libc::AF_UNIX, libc::SOCK_STREAM, 0)),
            ("udp", socket(libc::AF_INET, libc::SOCK_DGRAM, 0)),
            ("tcp", socket(libc::AF_INET, libc::SOCK_STREAM, 0)),
            ("mptcp", socket(libc::AF_INET, libc::SOCK_STREAM, MPTCP)),
        ];
        let mut lines = vec!["install=ok".to_owned()];
        lines.extend(sockets.map(|(name, outcome)| format!("{name}={outcome}")));
        lines.push(format!("socketpair={pair}"));
        lines.push(format!("io_uring_setup={ring}"));
        let mut echoed = [0u8; 4];
        let written = ours.write_all(b"ping");
        let read = theirs.read_exact(&mut echoed);
        lines.push(format!(
            "pair={:?} {:?} {:?}",
            written.is_ok(),
            read.is_ok(),
            String::from_utf8_lossy(&echoed)
        ));
        lines.join("\n")
    });
    let refused = io::Error::from_raw_os_error(libc::EPERM).to_string();
    assert_eq!(
        report.lines().collect::<Vec<_>>(),
        [
            "install=ok".to_owned(),
            format!("unix={refused}"),
            format!("udp={refused}"),
            format!("tcp={refused}"),
            format!("mptcp={refused}"),
            format!("socketpair={refused}"),
            format!("io_uring_setup={refused}"),
            "pair=true true \"ping\"".to_owned(),
        ],
        "status {status}"
    );
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "status {status}"
    );
}

/// Makes the child that ends by a signal not dumpable: the handler of core dumps of the host (systemd-coredump, say) is
/// not called for a process that is not dumpable, and a limit of 0 on the size of a core file does not stop it.
#[cfg(target_arch = "x86_64")]
fn not_dumpable() {
    const NOT_DUMPABLE: c_ulong = 0;
    // SAFETY: PR_SET_DUMPABLE takes plain integers, no pointer.
    unsafe {
        libc::prctl(
            libc::PR_SET_DUMPABLE,
            NOT_DUMPABLE,
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
        )
    };
}

// The x32 entry has the architecture of x86_64 and its own numbers, which are the numbers of x86_64 with a bit set:
// a call with the bit ends the process, even one that the filter lets through otherwise (`getpid`).
#[cfg(target_arch = "x86_64")]
#[test]
fn a_call_with_the_x32_bit_ends_the_process_with_sigsys() {
    let (report, status) = in_a_process_of_one_thread(|| {
        not_dumpable();
        if let Err(e) = set_no_new_privs().and_then(|()| install()) {
            return format!("install={e}");
        }
        // SAFETY: a call of the x32 numbers is ended by the filter before the kernel looks at it; `getpid` takes no
        // argument.
        unsafe { libc::syscall(libc::SYS_getpid | X32_SYSCALL_BIT as c_long) };
        "alive".to_owned()
    });
    assert_eq!(report, "");
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS,
        "status {status}"
    );
}

/// `getpid` through the 32-bit entry of the kernel (`int 0x80`), which has the architecture of i386 and its own
/// numbers.
#[cfg(target_arch = "x86_64")]
fn getpid_of_the_32_bit_entry() -> u32 {
    let pid: u32;
    // SAFETY: `int 0x80` with 20 in eax is the 32-bit call `getpid`: it takes no argument and changes only eax.
    unsafe { std::arch::asm!("int 0x80", inlateout("eax") 20u32 => pid, options(nostack)) };
    pid
}

// A call through the 32-bit entry ends the process, and the same call does not without the filter. A kernel that has
// the entry switched off (`ia32_emulation=0`) ends a process that tries it with another signal, and then there is
// nothing to try: the test does nothing.
#[cfg(target_arch = "x86_64")]
#[test]
fn a_call_of_the_32_bit_entry_ends_the_process_with_sigsys() {
    let (report, _) = in_a_process_of_one_thread(|| {
        not_dumpable();
        (getpid_of_the_32_bit_entry() == std::process::id()).to_string()
    });
    if report != "true" {
        return;
    }
    let (report, status) = in_a_process_of_one_thread(|| {
        not_dumpable();
        if let Err(e) = set_no_new_privs().and_then(|()| install()) {
            return format!("install={e}");
        }
        getpid_of_the_32_bit_entry().to_string()
    });
    assert_eq!(report, "");
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS,
        "status {status}"
    );
}
