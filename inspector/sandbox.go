package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// The system calls and constants below carry the names of the Linux uapi
// headers (linux/landlock.h, linux/prctl.h, linux/capability.h,
// linux/seccomp.h, linux/audit.h, asm/unistd.h) in their comments. The syscall
// package has no Landlock call and, on amd64, neither the prctl constants nor
// O_PATH, so they are written out here.
const (
	sysLandlockCreateRuleset = 444 // __NR_landlock_create_ruleset (the same number on x86_64 and aarch64)
	sysLandlockAddRule       = 445 // __NR_landlock_add_rule
	sysLandlockRestrictSelf  = 446 // __NR_landlock_restrict_self

	landlockCreateRulesetVersion = 1 << 0 // LANDLOCK_CREATE_RULESET_VERSION
	landlockCreateRulesetErrata  = 1 << 1 // LANDLOCK_CREATE_RULESET_ERRATA
	landlockRulePathBeneath      = 1      // LANDLOCK_RULE_PATH_BENEATH

	prSetNoNewPrivs      = 38 // PR_SET_NO_NEW_PRIVS
	prCapAmbient         = 47 // PR_CAP_AMBIENT
	prCapAmbientClearAll = 4  // PR_CAP_AMBIENT_CLEAR_ALL

	linuxCapabilityVersion3 = 0x20080522 // _LINUX_CAPABILITY_VERSION_3

	openPath = 0x200000 // O_PATH
)

// The rights of a Landlock rule set. A right that the rule set handles is
// refused unless a rule allows it, and the kernel refuses a rule set that names
// a right it does not know (EINVAL), so the rights handled are chosen by the
// ABI version that the kernel reports (handledRights).
const (
	// ABI 1: bits 0 to 12, from EXECUTE through MAKE_SYM.
	accessFSBase = 1<<13 - 1

	accessFSWriteFile  = 1 << 1  // LANDLOCK_ACCESS_FS_WRITE_FILE
	accessFSReadFile   = 1 << 2  // LANDLOCK_ACCESS_FS_READ_FILE
	accessFSRemoveFile = 1 << 5  // LANDLOCK_ACCESS_FS_REMOVE_FILE
	accessFSMakeReg    = 1 << 8  // LANDLOCK_ACCESS_FS_MAKE_REG
	accessFSRefer      = 1 << 13 // LANDLOCK_ACCESS_FS_REFER (ABI 2)
	accessFSTruncate   = 1 << 14 // LANDLOCK_ACCESS_FS_TRUNCATE (ABI 3)
	accessFSIoctlDev   = 1 << 15 // LANDLOCK_ACCESS_FS_IOCTL_DEV (ABI 5)

	accessNetBindTCP    = 1 << 0 // LANDLOCK_ACCESS_NET_BIND_TCP (ABI 4)
	accessNetConnectTCP = 1 << 1 // LANDLOCK_ACCESS_NET_CONNECT_TCP (ABI 4)

	scopeAbstractUnixSocket = 1 << 0 // LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (ABI 6)
	scopeSignal             = 1 << 1 // LANDLOCK_SCOPE_SIGNAL (ABI 6)

	// Erratum 2 of Landlock (scoped signal handling): the kernel always lets a
	// thread signal the other threads of its own process. The answer to the
	// errata query has bit N-1 set when erratum N is fixed.
	erratumScopedSignal = 1 << 1

	// What the inspector may do in TMPDIR: the files that Coraza makes there
	// (create, write, read, truncate, remove) and start-failure. It may not make
	// a directory, list one, link, rename out of it or execute anything.
	tmpDirAccess = accessFSReadFile | accessFSWriteFile | accessFSMakeReg | accessFSRemoveFile | accessFSTruncate
)

// errNoLandlock is the answer of a kernel without Landlock.
var errNoLandlock = errors.New("landlock is not available")

// sandbox takes away what the inspector does not need any more, for the whole
// process and for good: it can then reach no file outside TMPDIR, make no
// socket of any kind (TCP, UDP, unix, MPTCP, and none through io_uring),
// connect to no abstract unix socket, signal no process outside its own
// (its parent, the proxy), execute no program and has no capability left (an
// ambient CAP_NET_BIND_SERVICE of the service is inherited through exec). The
// rules are in memory by now; TMPDIR holds the temporary files of Coraza and
// start-failure, so it is the one place that stays reachable.
//
// Landlock takes the files, the TCP ports, the abstract unix sockets and the
// signals, as far as the version of the kernel's Landlock allows: the TCP rules
// need ABI 4, the abstract socket scope ABI 6, and the signal scope ABI 6 and
// the fix of erratum 2 (see prepareLandlock). It cannot take UDP, pathname unix
// sockets or MPTCP sockets (a socket made with IPPROTO_MPTCP is not a TCP
// socket to it), so a seccomp filter refuses the system calls that make a
// socket, on every kernel that can load the filter.
//
// It must run before the rules are parsed or any request is read. An error
// means the process is not (fully) restricted and must not go on. A kernel
// without Landlock gives errNoLandlock, a kernel that cannot load a seccomp
// filter gives the error of seccomp, and there is no way to run unrestricted.
//
// Landlock, no_new_privs, seccomp and the capability sets belong to one thread,
// and the Go runtime has many, so each of these calls goes through
// AllThreadsSyscall, which runs it on every thread and stops the program if the
// threads differ. A binary built with cgo cannot do that (the call returns
// ENOTSUP), so the inspector is built with CGO_ENABLED=0.
//
// The order matters. AllThreadsSyscall runs the call on one thread and then
// signals each other thread to run it, and the Go runtime signals threads to
// preempt them. Landlock puts each thread in a domain of its own, and with the
// signal scope a thread cannot signal a thread of another domain unless the
// kernel has the fix of erratum 2 (see prepareLandlock). So Landlock comes last:
// no call through AllThreadsSyscall follows it, and the call that enforces it
// has the signal scope only on a kernel that has the fix.
func sandbox(tmpDir string) error {
	// The time zone is read from a file on first use, and the process that
	// starts the inspector passes no TZ. Read after the restriction it would
	// silently be UTC, and the TIME variables of the rules would change.
	_ = time.Local.String()

	ruleset, err := prepareLandlock(tmpDir)
	if err != nil {
		return err
	}
	defer syscall.Close(ruleset)
	if err := dropCapabilities(); err != nil {
		return err
	}
	// Needed by landlock_restrict_self and seccomp for a process without
	// CAP_SYS_ADMIN, and it stops a later exec from gaining capabilities.
	if err := setNoNewPrivs(); err != nil {
		return err
	}
	if err := restrictSyscalls(); err != nil {
		return err
	}
	return enforceLandlock(ruleset)
}

// prepareLandlock makes the rule set of the process and returns its descriptor
// (close-on-exec): the one rule for TMPDIR, and the rights and scopes that the
// kernel's ABI version knows. Nothing is restricted yet.
//
// From ABI 6 the rule set scopes abstract unix sockets, and signals when the
// kernel says that erratum 2 is fixed. Without that fix, a thread under the
// signal scope cannot signal the other threads of its process once they are in
// different domains, and AllThreadsSyscall then waits for ever for a thread that
// never gets the signal. A query that fails or does not have the bit (a kernel
// older than the fix) leaves the signal scope out, as a kernel older than ABI 6
// has no scope at all.
func prepareLandlock(tmpDir string) (int, error) {
	abi, err := landlockABI()
	if err != nil {
		return -1, err
	}
	scopeSignals := false
	if abi >= 6 {
		errata, err := landlockErrata()
		scopeSignals = signalScopeIsSafe(errata, err)
	}
	fsRights, netRights, scoped := handledRights(abi, scopeSignals)
	ruleset, err := createRuleset(fsRights, netRights, scoped)
	if err != nil {
		return -1, err
	}
	if err := allowTmpDir(ruleset, tmpDir, fsRights&tmpDirAccess); err != nil {
		syscall.Close(ruleset)
		return -1, err
	}
	return ruleset, nil
}

// enforceLandlock restricts every thread with the rule set. It is the last
// call through AllThreadsSyscall (see sandbox).
func enforceLandlock(ruleset int) error {
	if _, _, e := syscall.AllThreadsSyscall(sysLandlockRestrictSelf, uintptr(ruleset), 0, 0); e != 0 {
		return fmt.Errorf("landlock restrict: %w", e)
	}
	return nil
}

// landlockABI returns the highest Landlock ABI version of the kernel.
func landlockABI() (int, error) {
	v, _, e := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if e != 0 {
		return 0, abiError(e)
	}
	if v < 1 || v > 1<<16 { // the kernel gives a small positive number
		return 0, fmt.Errorf("landlock version: unexpected value %d", v)
	}
	return int(v), nil
}

// abiError names the failure of the version query. ENOSYS is a kernel built
// without Landlock and EOPNOTSUPP one that has it switched off at boot; any
// other errno (EPERM from a filter on system calls, for one) is reported as it is.
func abiError(e syscall.Errno) error {
	if e == syscall.ENOSYS || e == syscall.EOPNOTSUPP {
		return errNoLandlock
	}
	return fmt.Errorf("landlock version: %w", e)
}

// landlockErrata returns the errata of Landlock that the kernel has fixed, as a
// bit mask (bit N-1 for erratum N). Zero is an answer too: nothing is fixed.
func landlockErrata() (uint64, error) {
	v, _, e := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetErrata)
	if e != 0 {
		return 0, fmt.Errorf("landlock errata: %w", e)
	}
	if v > 1<<31-1 { // the kernel gives a non-negative int
		return 0, fmt.Errorf("landlock errata: unexpected value %d", v)
	}
	return uint64(v), nil
}

// signalScopeIsSafe tells from the answer to the errata query whether a
// signal scope is safe for a process with many threads: only when the query
// worked and erratum 2 is fixed.
func signalScopeIsSafe(errata uint64, err error) bool {
	return err == nil && errata&erratumScopedSignal != 0
}

// handledRights returns the file and the TCP rights and the scopes that a rule
// set handles on a kernel with the given ABI version: all that the version
// knows, so that whatever a rule does not allow is refused. The signal scope is
// asked for by scopeSignals and is left out below ABI 6, which has no scope. A
// version newer than the ones listed here adds rights that this code does not
// know and so does not handle.
func handledRights(abi int, scopeSignals bool) (fsRights, netRights, scoped uint64) {
	fsRights = accessFSBase
	if abi >= 2 {
		fsRights |= accessFSRefer
	}
	if abi >= 3 {
		fsRights |= accessFSTruncate
	}
	if abi >= 5 {
		fsRights |= accessFSIoctlDev
	}
	if abi >= 4 {
		netRights = accessNetBindTCP | accessNetConnectTCP
	}
	if abi >= 6 {
		scoped = scopeAbstractUnixSocket
		if scopeSignals {
			scoped |= scopeSignal
		}
	}
	return fsRights, netRights, scoped
}

// createRuleset makes a rule set that handles the given rights and scopes and
// returns its descriptor (close-on-exec). It has no TCP rule, so a handled TCP
// right is refused for every port.
func createRuleset(fsRights, netRights, scoped uint64) (int, error) {
	// struct landlock_ruleset_attr: handled_access_fs, handled_access_net and
	// scoped, 24 bytes. A kernel that knows fewer fields accepts the longer
	// struct while the extra bytes are zero (handled_access_net is 0 below ABI 4
	// and scoped below ABI 6), and one that knows more fields reads the missing
	// ones as zero.
	var attr [24]byte
	binary.NativeEndian.PutUint64(attr[0:], fsRights)
	binary.NativeEndian.PutUint64(attr[8:], netRights)
	binary.NativeEndian.PutUint64(attr[16:], scoped)
	fd, _, e := syscall.Syscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr[0])), uintptr(len(attr)), 0)
	if e != 0 {
		return -1, fmt.Errorf("landlock ruleset: %w", e)
	}
	return int(fd), nil
}

// allowTmpDir adds the one rule of the rule set: the access of allowed to
// everything beneath dir. dir is opened as a directory and not through a
// link; the error is an errno, so it holds no path.
func allowTmpDir(ruleset int, dir string, allowed uint64) error {
	fd, err := syscall.Open(dir, openPath|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open TMPDIR: %w", err)
	}
	defer syscall.Close(fd)
	// struct landlock_path_beneath_attr, packed to 12 bytes: u64 allowed_access,
	// s32 parent_fd.
	var attr [12]byte
	binary.NativeEndian.PutUint64(attr[0:], allowed)
	binary.NativeEndian.PutUint32(attr[8:], uint32(fd))
	if _, _, e := syscall.Syscall6(sysLandlockAddRule, uintptr(ruleset), landlockRulePathBeneath, uintptr(unsafe.Pointer(&attr[0])), 0, 0, 0); e != 0 {
		return fmt.Errorf("landlock rule: %w", e)
	}
	return nil
}

// dropCapabilities empties the ambient set and then the effective, permitted
// and inheritable sets, on every thread. The bounding set stays: changing it
// needs CAP_SETPCAP, and with no_new_privs and an empty permitted set an exec
// cannot bring anything back.
func dropCapabilities() error {
	if _, _, e := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClearAll, 0, 0, 0, 0); e != 0 {
		// The first call through AllThreadsSyscall: it gives ENOTSUP only in a
		// binary built with cgo, which cannot be restricted on every thread.
		if e == syscall.ENOTSUP {
			return errors.New("the inspector is built with cgo and cannot restrict every thread")
		}
		return fmt.Errorf("clear ambient capabilities: %w", e)
	}
	// struct __user_cap_header_struct: u32 version, int pid (0 is the calling
	// thread); then two __user_cap_data_struct (effective, permitted,
	// inheritable; 3 x u32 each), all zero.
	var header [8]byte
	binary.NativeEndian.PutUint32(header[0:], linuxCapabilityVersion3)
	var data [24]byte
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header[0])), uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return fmt.Errorf("drop capabilities: %w", e)
	}
	return nil
}

// setNoNewPrivs sets no_new_privs on every thread.
func setNoNewPrivs() error {
	if _, _, e := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("no_new_privs: %w", e)
	}
	return nil
}

// The operation and the results of a seccomp filter (linux/seccomp.h), the
// offsets of struct seccomp_data, and the bit that a system call number of the
// x32 ABI has set (asm/unistd.h).
const (
	seccompSetModeFilter = 1 // SECCOMP_SET_MODE_FILTER

	seccompRetKillProcess = 0x80000000 // SECCOMP_RET_KILL_PROCESS
	seccompRetErrno       = 0x00050000 // SECCOMP_RET_ERRNO (the low 16 bits are the errno)
	seccompRetAllow       = 0x7fff0000 // SECCOMP_RET_ALLOW

	// struct seccomp_data: int nr at offset 0, __u32 arch at offset 4.
	seccompDataNr   = 0
	seccompDataArch = 4

	x32SyscallBit = 0x40000000 // __X32_SYSCALL_BIT
)

// seccompArch is what the filter needs to know about one architecture.
type seccompArch struct {
	audit      uint32   // AUDIT_ARCH_*: the arch that seccomp_data holds for it
	sysSeccomp uintptr  // __NR_seccomp
	refused    []uint32 // __NR_socket, __NR_socketpair and __NR_io_uring_setup
	x32        bool     // the kernel also runs x32 programs, whose numbers have x32SyscallBit set
}

// seccompArchOf returns the architecture with the given GOARCH name. The numbers
// are written out: the syscall package has no number for seccomp on amd64 and
// none for io_uring_setup, and the filter of one architecture is built for
// another in the tests.
func seccompArchOf(goarch string) (seccompArch, bool) {
	switch goarch {
	case "amd64":
		return seccompArch{audit: 0xc000003e, sysSeccomp: 317, refused: []uint32{41, 53, 425}, x32: true}, true // AUDIT_ARCH_X86_64
	case "arm64":
		return seccompArch{audit: 0xc00000b7, sysSeccomp: 277, refused: []uint32{198, 199, 425}}, true // AUDIT_ARCH_AARCH64
	}
	return seccompArch{}, false
}

// filter returns the seccomp program of the architecture:
//
//   - a call that does not come through the architecture's own ABI (the 32-bit
//     ABI of x86_64, entered with int 0x80, or its x32 ABI, which reports the
//     arch of x86_64 with a bit set in the number) kills the process. Without
//     this the list below could be passed by the numbers of another ABI;
//   - socket, socketpair and io_uring_setup fail with EPERM (io_uring can make a
//     socket without the socket call). It is an error and not a kill: the
//     inspector with the ModSecurity engine has the same filter, and its engine
//     tries to make a socket while it starts and goes on without it;
//   - every other call is allowed.
//
// The jumps are one byte, and refused has a handful of numbers.
func (a seccompArch) filter() []syscall.SockFilter {
	const (
		ldAbs = syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS
		jeq   = syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K
		jset  = syscall.BPF_JMP | syscall.BPF_JSET | syscall.BPF_K
		ret   = syscall.BPF_RET | syscall.BPF_K
	)
	stmt := func(code uint16, k uint32) syscall.SockFilter { return syscall.SockFilter{Code: code, K: k} }
	jump := func(code uint16, k uint32, jt, jf uint8) syscall.SockFilter {
		return syscall.SockFilter{Code: code, K: k, Jt: jt, Jf: jf}
	}
	prog := []syscall.SockFilter{
		stmt(ldAbs, seccompDataArch),
		jump(jeq, a.audit, 1, 0), // the arch: go on; any other: the kill that follows
		stmt(ret, seccompRetKillProcess),
		stmt(ldAbs, seccompDataNr),
	}
	if a.x32 {
		prog = append(prog, jump(jset, x32SyscallBit, 0, 1), stmt(ret, seccompRetKillProcess))
	}
	for i, nr := range a.refused { // a match jumps over the rest of the list and the allow
		prog = append(prog, jump(jeq, nr, uint8(len(a.refused)-i), 0))
	}
	return append(prog, stmt(ret, seccompRetAllow), stmt(ret, seccompRetErrno|uint32(syscall.EPERM)))
}

// restrictSyscalls loads the seccomp filter on every thread (no_new_privs must
// be set). Threads that exist later inherit it. A kernel that cannot load a
// filter, or an architecture that has no filter here, gives an error.
func restrictSyscalls() error {
	a, ok := seccompArchOf(runtime.GOARCH)
	if !ok {
		return fmt.Errorf("seccomp: unsupported architecture %s", runtime.GOARCH)
	}
	prog := a.filter()
	fprog := syscall.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	// AllThreadsSyscall6 keeps fprog alive for the call (go:uintptrescapes), and
	// fprog holds prog.
	if _, _, e := syscall.AllThreadsSyscall6(a.sysSeccomp, seccompSetModeFilter, 0, uintptr(unsafe.Pointer(&fprog)), 0, 0, 0); e != 0 {
		return fmt.Errorf("seccomp: %w", e)
	}
	return nil
}
