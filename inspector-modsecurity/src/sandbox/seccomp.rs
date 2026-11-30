//! The seccomp filter of the process: the system calls that make a socket are refused, and so is a call of another
//! architecture.
//!
//! Landlock does not see UDP, a unix socket that has a path (a control socket, say) or an MPTCP socket, and from
//! ABI 6 it sees only the abstract unix sockets. The process makes no socket after it has restricted itself: the one
//! connection that it needs is descriptor 0, which the kernel made and handed over. So the filter refuses `socket`
//! and `socketpair` whatever the domain and the type are, and `io_uring_setup` too, because an io_uring ring can make a
//! socket (`IORING_OP_SOCKET`) without the filter of the system calls seeing it. A refused call fails with `EPERM`
//! and the process goes on: the engine library asks for one socket while it is made (to read the hardware address that
//! its identifiers use) and goes on without it, and a call that is refused with a signal would end the process there.
//!
//! The filter lets every other call through, which is sound only if no other way reaches the refused calls. So it
//! first ends the process (`SECCOMP_RET_KILL_PROCESS`) for a call that is not of the architecture that this program is
//! built for: the 32-bit entry of a 64-bit kernel has other numbers (and one call, `socketcall`, for all the socket
//! calls), and on x86_64 the x32 entry has the same architecture and the numbers of x86_64 with `__X32_SYSCALL_BIT`
//! set. The program does not call those. Where the filter is not written for the architecture, the build fails.
//!
//! The filter is put on the calling thread, which is the whole process because it has one thread, and it needs
//! `no_new_privs` to be set before (`set_no_new_privs`). It holds the numbers of `libc` for the architecture, which are
//! different on x86_64 and aarch64. A kernel without seccomp filters, and a container whose profile refuses the
//! `seccomp` call, make `install` fail, and the start is refused.

use std::mem::offset_of;

use libc::{c_long, c_ushort, sock_filter, sock_fprog};

use super::{Error, NONE};

#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
const AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64: EM_X86_64 (62), __AUDIT_ARCH_64BIT, __AUDIT_ARCH_LE
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
const AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64: EM_AARCH64 (183), __AUDIT_ARCH_64BIT, __AUDIT_ARCH_LE
#[cfg(not(any(
    all(target_arch = "x86_64", target_pointer_width = "64"),
    all(target_arch = "aarch64", target_endian = "little")
)))]
compile_error!("the seccomp filter is written for 64-bit x86_64 and little-endian aarch64 only");

#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000; // __X32_SYSCALL_BIT

/// The instructions of the x32 gate, which only x86_64 has: the test of the x32 bit and the answer that ends the
/// process.
#[cfg(target_arch = "x86_64")]
const X32_GATE: usize = 2;
#[cfg(not(target_arch = "x86_64"))]
const X32_GATE: usize = 0;

/// The calls that are refused: the ones that make a socket, or a ring that can.
const REFUSED: [u32; 3] = [
    libc::SYS_socket as u32,
    libc::SYS_socketpair as u32,
    libc::SYS_io_uring_setup as u32,
];

// struct sock_filter codes of linux/filter.h.
const LOAD_WORD: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
const JUMP_IF_EQUAL: u32 = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
#[cfg(target_arch = "x86_64")]
const JUMP_IF_SET: u32 = libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K;
const RETURN: u32 = libc::BPF_RET | libc::BPF_K;

// What the filter answers (linux/seccomp.h). The errno of a refusal is in the low 16 bits.
const KILL: u32 = libc::SECCOMP_RET_KILL_PROCESS;
const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
const REFUSE: u32 = libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32 & libc::SECCOMP_RET_DATA);

// Where the number and the architecture of the call are in struct seccomp_data.
const DATA_NR: u32 = offset_of!(libc::seccomp_data, nr) as u32;
const DATA_ARCH: u32 = offset_of!(libc::seccomp_data, arch) as u32;

/// The instructions: the architecture gate, the number of the call, the x32 gate (x86_64), a test for each refused
/// call, and the two answers.
const LEN: usize = 4 + X32_GATE + REFUSED.len() + 2;

// The kernel takes up to BPF_MAXINSNS instructions, and a jump is a byte.
const _: () = assert!(LEN <= libc::BPF_MAXINSNS as usize && REFUSED.len() < 256);

const fn statement(code: u32, k: u32) -> sock_filter {
    sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    }
}

/// A conditional jump: the next `jt` instructions are skipped when the test is true, and `jf` when it is false.
const fn jump(code: u32, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    }
}

/// Builds the filter, as the module describes it. For x86_64 it is:
///
/// ```text
///  0: load the architecture          1: if it is x86_64, skip 1        2: kill the process
///  3: load the number                4: if the x32 bit is not set, skip 1   5: kill the process (the x32 bit is set)
///  6: if socket, skip 3              7: if socketpair, skip 2          8: if io_uring_setup, skip 1
///  9: allow                         10: refuse with EPERM
/// ```
///
/// (4 and 5 are only on x86_64; a jump counts the instructions that it skips, so the others are the same without them.)
const fn build() -> [sock_filter; LEN] {
    let mut program = [statement(0, 0); LEN];
    program[0] = statement(LOAD_WORD, DATA_ARCH);
    program[1] = jump(JUMP_IF_EQUAL, AUDIT_ARCH, 1, 0);
    program[2] = statement(RETURN, KILL);
    program[3] = statement(LOAD_WORD, DATA_NR);
    let mut at = 4;
    #[cfg(target_arch = "x86_64")]
    {
        // The jump skips the next instruction when the bit is not set.
        program[at] = jump(JUMP_IF_SET, X32_SYSCALL_BIT, 0, 1);
        program[at + 1] = statement(RETURN, KILL);
        at += 2;
    }
    let mut refused = 0;
    while refused < REFUSED.len() {
        // The refusal is after the tests that are left and the answer that allows the call.
        let skip = (REFUSED.len() - refused) as u8;
        program[at] = jump(JUMP_IF_EQUAL, REFUSED[refused], skip, 0);
        at += 1;
        refused += 1;
    }
    program[at] = statement(RETURN, ALLOW);
    program[at + 1] = statement(RETURN, REFUSE);
    program
}

static PROGRAM: [sock_filter; LEN] = build();

/// Puts the filter on the process. `no_new_privs` must be set already. A failure keeps its errno: a kernel without
/// seccomp filters gives ENOSYS or EINVAL.
pub(super) fn install() -> Result<(), Error> {
    let program = sock_fprog {
        len: LEN as c_ushort,
        filter: PROGRAM.as_ptr().cast_mut(),
    };
    // SAFETY: `program` is a live struct that holds the length and the address of `PROGRAM`, which has that many
    // instructions; the kernel copies them and does not write to them. The flags are 0: the filter is for this
    // thread, which is the whole process.
    let installed = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            c_long::from(libc::SECCOMP_SET_MODE_FILTER),
            NONE,
            &raw const program,
        )
    };
    if installed != 0 {
        return Err(Error::call("seccomp"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
