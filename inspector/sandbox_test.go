package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const (
	prSetDumpable     = 4  // PR_SET_DUMPABLE
	prGetNoNewPrivs   = 39 // PR_GET_NO_NEW_PRIVS
	prCapAmbientIsSet = 1  // PR_CAP_AMBIENT_IS_SET
	capNetBindService = 10 // CAP_NET_BIND_SERVICE

	ipprotoMPTCP      = 262 // IPPROTO_MPTCP
	sysIoUringSetup   = 425 // __NR_io_uring_setup (the same number on x86_64 and aarch64)
	ioUringParamsSize = 120 // sizeof(struct io_uring_params)

	// probeThreads is the number of threads that exist before the sandbox and
	// are probed after it, one goroutine each.
	probeThreads = 4
)

// The rights and scopes handled per ABI version, at the borders where a version
// adds some: 1 to 2 (REFER), 2 to 3 (TRUNCATE), 3 to 4 (TCP), 4 to 5
// (IOCTL_DEV), 5 to 6 (the scopes). The signal scope is only asked for, and is
// left out where there is no scope.
func TestHandledRights(t *testing.T) {
	for _, c := range []struct {
		abi             int
		signals         bool
		fs, tcp, scoped uint64
	}{
		{1, false, 0x1fff, 0, 0},
		{2, false, 0x3fff, 0, 0},
		{3, false, 0x7fff, 0, 0},
		{4, false, 0x7fff, 0x3, 0},
		{5, true, 0xffff, 0x3, 0},
		{6, false, 0xffff, 0x3, 0x1},
		{6, true, 0xffff, 0x3, 0x3},
		{8, true, 0xffff, 0x3, 0x3},
	} {
		if fs, tcp, scoped := handledRights(c.abi, c.signals); fs != c.fs || tcp != c.tcp || scoped != c.scoped {
			t.Errorf("abi %d signals %v: fs %#x tcp %#x scoped %#x, want fs %#x tcp %#x scoped %#x",
				c.abi, c.signals, fs, tcp, scoped, c.fs, c.tcp, c.scoped)
		}
	}
}

// The signal scope needs the answer to the errata query to say that erratum 2
// is fixed. A query that fails, and an answer without the bit, leave it out.
func TestSignalScopeIsSafe(t *testing.T) {
	for _, c := range []struct {
		errata uint64
		err    error
		want   bool
	}{
		{0b0010, nil, true},
		{0b1111, nil, true},
		{0b0000, nil, false},
		{0b1101, nil, false},
		{0b0010, syscall.EINVAL, false},
		{0b1111, errors.New("unexpected value"), false},
	} {
		if got := signalScopeIsSafe(c.errata, c.err); got != c.want {
			t.Errorf("errata %#b, error %v: %v, want %v", c.errata, c.err, got, c.want)
		}
	}
}

// A kernel without Landlock (ENOSYS) or with it switched off (EOPNOTSUPP) is
// "not available"; any other errno is an error that keeps its errno.
func TestABIError(t *testing.T) {
	for _, e := range []syscall.Errno{syscall.ENOSYS, syscall.EOPNOTSUPP} {
		if err := abiError(e); !errors.Is(err, errNoLandlock) {
			t.Errorf("%v: %v", e, err)
		}
	}
	for _, e := range []syscall.Errno{syscall.EPERM, syscall.EINVAL} {
		if err := abiError(e); err == nil || errors.Is(err, errNoLandlock) || !errors.Is(err, e) {
			t.Errorf("%v: %v", e, err)
		}
	}
}

// The filter of each architecture, run as the kernel would run it on a
// seccomp_data: the three calls fail with EPERM and their neighbours pass, a
// call through any other ABI kills, and an architecture that is not known has
// no filter. The numbers are spelled out here again, so that a typo in one
// place shows.
func TestSeccompFilter(t *testing.T) {
	const (
		refused = seccompRetErrno | uint32(syscall.EPERM)
		kill    = seccompRetKillProcess
		allow   = seccompRetAllow
		i386    = 0x40000003 // AUDIT_ARCH_I386
	)
	for _, c := range []struct {
		goarch                      string
		audit, other                uint32
		socket, pair, ring, seccomp uint32
		x32                         bool
	}{
		{"amd64", 0xc000003e, 0xc00000b7, 41, 53, 425, 317, true},
		{"arm64", 0xc00000b7, 0xc000003e, 198, 199, 425, 277, false},
	} {
		a, ok := seccompArchOf(c.goarch)
		if !ok || a.audit != c.audit || a.sysSeccomp != uintptr(c.seccomp) || !slices.Equal(a.refused, []uint32{c.socket, c.pair, c.ring}) || a.x32 != c.x32 {
			t.Fatalf("%s: %+v", c.goarch, a)
		}
		prog := a.filter()
		for _, nr := range []uint32{c.socket, c.pair, c.ring} {
			if got := runFilter(t, prog, c.audit, nr); got != refused {
				t.Errorf("%s: call %d: %#x, want %#x", c.goarch, nr, got, uint32(refused))
			}
		}
		for _, nr := range []uint32{0, c.socket - 1, c.socket + 1, c.pair - 1, c.pair + 1, c.ring - 1, c.ring + 1, c.seccomp} {
			want := uint32(allow)
			if slices.Contains(a.refused, nr) {
				want = refused
			}
			if got := runFilter(t, prog, c.audit, nr); got != want {
				t.Errorf("%s: call %d: %#x, want %#x", c.goarch, nr, got, want)
			}
		}
		for _, arch := range []uint32{c.other, i386, 0, c.audit ^ 1} {
			if got := runFilter(t, prog, arch, c.socket); got != kill {
				t.Errorf("%s: arch %#x: %#x, want %#x", c.goarch, arch, got, uint32(kill))
			}
		}
		if c.x32 {
			for _, nr := range []uint32{0, c.socket} {
				if got := runFilter(t, prog, c.audit, nr|x32SyscallBit); got != kill {
					t.Errorf("%s: x32 call %d: %#x, want %#x", c.goarch, nr, got, uint32(kill))
				}
			}
		}
		if c.goarch == runtime.GOARCH && (c.socket != syscall.SYS_SOCKET || c.pair != syscall.SYS_SOCKETPAIR) {
			t.Errorf("%s: socket %d, socketpair %d are not the numbers of the syscall package", c.goarch, c.socket, c.pair)
		}
	}
	if _, ok := seccompArchOf("386"); ok {
		t.Error("386 has a filter")
	}
}

// runFilter runs a BPF program on a seccomp_data with the given arch and
// number, for the instructions that the filter uses, and returns its result.
func runFilter(t *testing.T, prog []syscall.SockFilter, arch, nr uint32) uint32 {
	t.Helper()
	var a uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		switch in.Code {
		case syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS:
			switch in.K {
			case seccompDataNr:
				a = nr
			case seccompDataArch:
				a = arch
			default:
				t.Fatalf("instruction %d loads offset %d", pc, in.K)
			}
		case syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K:
			if a == in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case syscall.BPF_JMP | syscall.BPF_JSET | syscall.BPF_K:
			if a&in.K != 0 {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case syscall.BPF_RET | syscall.BPF_K:
			return in.K
		default:
			t.Fatalf("instruction %d has code %#x", pc, in.Code)
		}
	}
	t.Fatal("the program runs off its end")
	return 0
}

// What the kernel of the test will scope: from ABI 6 the abstract unix sockets,
// and signals when the kernel has the fix that prepareLandlock asks for.
type kernelScope struct {
	abi              int
	abstract, signal bool
}

func scopeOfKernel(t *testing.T) kernelScope {
	t.Helper()
	abi, err := landlockABI()
	if err != nil {
		t.Fatal(err)
	}
	k := kernelScope{abi: abi, abstract: abi >= 6}
	if abi >= 6 {
		errata, err := landlockErrata()
		k.signal = signalScopeIsSafe(errata, err)
		t.Logf("landlock errata %#b, query error %v", errata, err)
	}
	t.Logf("landlock abi %d, abstract socket scope %v, signal scope %v", k.abi, k.abstract, k.signal)
	return k
}

// The sandbox cannot be undone, so it is applied in a child process: the test
// binary runs itself in a mode (TestMain), applies the sandbox, or one layer of
// it, to a fresh TMPDIR and prints one line "name=result" for each thing it
// then tries. The parent checks the lines. The child also tries from threads
// that existed before the sandbox, to see that every thread was restricted.
//
// The layers hide each other: with seccomp on, a socket cannot be made, so the
// TCP rules of Landlock and the abstract socket scope are tried in a child that
// has Landlock only, and the sockets in a child that has seccomp only.

// The whole sandbox: Landlock on the files, signals and capabilities, and the
// refusal of every socket; the process still runs a garbage collection with
// goroutines that only a signal can stop.
func TestSandbox(t *testing.T) {
	k := scopeOfKernel(t)
	want := []string{
		"sandbox=ok",
		"read outside=" + syscall.EACCES.Error(),
		"files in TMPDIR=ok",
		"mkdir in TMPDIR=" + syscall.EACCES.Error(),
		"list TMPDIR=" + syscall.EACCES.Error(),
		"exec=" + syscall.EACCES.Error(),
		"socket=" + syscall.EPERM.Error(),
		"kill parent=" + signalResult(k),
		"capabilities=ok",
		"threads=ok",
		"gc=ok",
	}
	wantLines(t, runProbe(t, "sandbox"), want)
}

// Landlock alone: the files, the TCP rules (on sockets that were made before),
// and the scopes, as far as the kernel has them.
func TestLandlockLayer(t *testing.T) {
	k := scopeOfKernel(t)
	tcp, abstract := "ok", "ok" // Landlock restricts TCP from ABI 4
	if k.abi >= 4 {
		tcp = syscall.EACCES.Error()
	}
	if k.abstract {
		abstract = syscall.EPERM.Error()
	}
	want := []string{
		"sandbox=ok",
		"read outside=" + syscall.EACCES.Error(),
		"files in TMPDIR=ok",
		"mkdir in TMPDIR=" + syscall.EACCES.Error(),
		"list TMPDIR=" + syscall.EACCES.Error(),
		"exec=" + syscall.EACCES.Error(),
		"bind=" + tcp,
		"connect=" + tcp,
		"kill parent=" + signalResult(k),
		"kill self=ok",
		"abstract=" + abstract,
		"threads=ok",
	}
	wantLines(t, runProbe(t, "landlock"), want)
}

// seccomp alone: no socket of any kind, no socketpair, no io_uring (which can
// make a socket); a pair that was made before still works.
func TestSeccompLayer(t *testing.T) {
	refused := syscall.EPERM.Error()
	want := []string{
		"sandbox=ok",
		"socket unix=" + refused,
		"socket udp=" + refused,
		"socket tcp=" + refused,
		"socket mptcp=" + refused,
		"socketpair=" + refused,
		"io_uring_setup=" + refused,
		"pair made before=ok",
		"threads=ok",
	}
	wantLines(t, runProbe(t, "seccomp"), want)
}

// A call through the x32 ABI kills the process with SIGSYS.
func TestSeccompKillsX32(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the x32 ABI is of x86_64")
	}
	r := runProbe(t, "x32")
	var ee *exec.ExitError
	if !errors.As(r.err, &ee) {
		t.Fatalf("probe: %v (stdout %q, stderr %q)", r.err, r.out, r.stderr)
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGSYS || r.out != "sandbox=ok\n" {
		t.Fatalf("probe: %v (stdout %q, stderr %q)", r.err, r.out, r.stderr)
	}
}

// signalResult is what a signal to the parent gives: refused with the scope.
func signalResult(k kernelScope) string {
	if k.signal {
		return syscall.EPERM.Error()
	}
	return "ok"
}

type probeRun struct {
	out, stderr string
	err         error
}

// runProbe runs the test binary as the child of the given mode, with a TMPDIR
// that it may use, a file outside it that is readable, a TCP listener to
// connect to and an abstract unix socket that listens.
func runProbe(t *testing.T, mode string) probeRun {
	t.Helper()
	dir := t.TempDir()
	tmp := filepath.Join(dir, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "outside")
	if err := os.WriteFile(outside, []byte("readable"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	name := fmt.Sprintf("@tkv0-test-%d-%d", os.Getpid(), time.Now().UnixNano())
	aln, err := net.Listen("unix", name)
	if err != nil {
		t.Fatal(err)
	}
	defer aln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0])
	cmd.Env = []string{
		"TKV0_TEST_MODE=" + mode, "TKV0_TEST_OUTSIDE=" + outside, "TKV0_TEST_CONNECT=" + ln.Addr().String(),
		"TKV0_TEST_ABSTRACT=" + name, "TMPDIR=" + tmp, "GOMAXPROCS=2",
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	return probeRun{out: string(out), stderr: stderr.String(), err: err}
}

func wantLines(t *testing.T, r probeRun, want []string) {
	t.Helper()
	if r.err != nil {
		t.Fatalf("probe: %v (stdout %q, stderr %q)", r.err, r.out, r.stderr)
	}
	if got := strings.Split(strings.TrimSuffix(r.out, "\n"), "\n"); !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s\n(stderr %q)", strings.Join(got, "\n"), strings.Join(want, "\n"), r.stderr)
	}
}

// sandboxProbe is the child of the sandbox tests. mode is what it applies:
// "sandbox" is the whole sandbox, "landlock" and "seccomp" one layer, and "x32"
// is seccomp and then a call through the x32 ABI. It returns the exit code.
func sandboxProbe(mode string) int {
	tmp, outside := os.Getenv("TMPDIR"), os.Getenv("TKV0_TEST_OUTSIDE")

	// Made before the restriction: a connected pair, and two TCP sockets for the
	// bind and the connect that the TCP rules refuse.
	pair, err1 := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	bindFd, err2 := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	connectFd, err3 := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err := errors.Join(err1, err2, err3); err != nil {
		fmt.Println("sockets before=" + result(err))
		return 1
	}
	if mode == "x32" {
		// A process killed by KILL_PROCESS is dumped, and a core handler that is
		// a pipe runs even when the core size limit is 0. One that is not
		// dumpable is not dumped.
		if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); e != 0 {
			fmt.Println("dumpable=" + e.Error())
			return 1
		}
	}

	// Threads that exist before the sandbox: each is held by a goroutine that
	// stays on its thread and waits.
	ready, start, done := make(chan struct{}), make(chan struct{}), make(chan string)
	for i := 0; i < probeThreads; i++ {
		go func() {
			runtime.LockOSThread()
			ready <- struct{}{}
			<-start
			done <- confined(mode, outside)
		}()
	}
	for i := 0; i < probeThreads; i++ {
		<-ready
	}

	var err error
	switch mode {
	case "sandbox":
		err = sandbox(tmp)
	case "landlock":
		err = landlockOnly(tmp)
	default:
		err = seccompOnly()
	}
	if err != nil {
		fmt.Println("sandbox=" + result(err)) // the probes below would run unrestricted
		return 1
	}
	lines := []string{"sandbox=ok"}
	switch mode {
	case "sandbox":
		lines = append(lines, fileProbes(tmp, outside)...)
		lines = append(lines, "socket="+result(makeSocket(syscall.AF_INET, syscall.SOCK_STREAM, 0)))
		lines = append(lines, "kill parent="+result(syscall.Kill(syscall.Getppid(), 0)))
		lines = append(lines, "capabilities="+capsLeft())
	case "landlock":
		lines = append(lines, fileProbes(tmp, outside)...)
		lines = append(lines, "bind="+result(syscall.Bind(bindFd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}})))
		lines = append(lines, "connect="+result(connectOnce(connectFd, os.Getenv("TKV0_TEST_CONNECT"))))
		lines = append(lines, "kill parent="+result(syscall.Kill(syscall.Getppid(), 0)))
		lines = append(lines, "kill self="+result(syscall.Kill(syscall.Getpid(), 0)))
		lines = append(lines, "abstract="+result(connectAbstract(os.Getenv("TKV0_TEST_ABSTRACT"))))
	case "seccomp":
		lines = append(lines, socketProbes(pair)...)
	case "x32":
		fmt.Println("sandbox=ok")
		syscall.RawSyscall(syscall.SYS_SOCKET|x32SyscallBit, syscall.AF_UNIX, syscall.SOCK_STREAM, 0) // does not return
		fmt.Println("x32 call returned")
		return 1
	}

	close(start)
	threads := "ok"
	for i := 0; i < probeThreads; i++ {
		if r := <-done; r != "ok" {
			threads = r
		}
	}
	lines = append(lines, "threads="+threads)
	if mode == "sandbox" {
		lines = append(lines, "gc="+spinAndCollect())
	}
	fmt.Println(strings.Join(lines, "\n"))
	return 0
}

// landlockOnly and seccompOnly apply one layer, with the no_new_privs that both
// need.
func landlockOnly(tmp string) error {
	ruleset, err := prepareLandlock(tmp)
	if err != nil {
		return err
	}
	defer syscall.Close(ruleset)
	if err := setNoNewPrivs(); err != nil {
		return err
	}
	return enforceLandlock(ruleset)
}

func seccompOnly() error {
	if err := setNoNewPrivs(); err != nil {
		return err
	}
	return restrictSyscalls()
}

// result is "ok" for nil, the errno text for an error that holds an errno (no
// path in it) and the text of the error otherwise.
func result(err error) string {
	var errno syscall.Errno
	switch {
	case err == nil:
		return "ok"
	case errors.As(err, &errno):
		return errno.Error()
	}
	return err.Error()
}

// fileProbes are the things that Landlock lets and does not let the inspector
// do with files.
func fileProbes(tmp, outside string) []string {
	_, err := os.ReadFile(outside)
	lines := []string{"read outside=" + result(err)}
	lines = append(lines, "files in TMPDIR="+result(tmpFiles(tmp)))
	lines = append(lines, "mkdir in TMPDIR="+result(syscall.Mkdir(filepath.Join(tmp, "d"), 0o700)))
	_, err = os.ReadDir(tmp)
	lines = append(lines, "list TMPDIR="+result(err))
	return append(lines, "exec="+result(syscall.Exec("/bin/true", []string{"true"}, nil))) // returns only on an error
}

// tmpFiles does with a file in dir what Coraza does there: create and write it,
// cut it, read it and remove it.
func tmpFiles(dir string) error {
	p := filepath.Join(dir, "probe")
	if err := os.WriteFile(p, []byte("abc"), 0o600); err != nil {
		return err
	}
	if err := os.Truncate(p, 1); err != nil {
		return err
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "a" {
		return fmt.Errorf("read back %q: %v", b, err)
	}
	return os.Remove(p)
}

// socketProbes try the calls that make a socket, with the system calls and not
// the net package, which would try other address families first.
func socketProbes(pair [2]int) []string {
	_, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	params := make([]byte, ioUringParamsSize)
	_, _, e := syscall.Syscall(sysIoUringSetup, 1, uintptr(unsafe.Pointer(&params[0])), 0)
	var ring error
	if e != 0 {
		ring = e
	}
	return []string{
		"socket unix=" + result(makeSocket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)),
		"socket udp=" + result(makeSocket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)),
		"socket tcp=" + result(makeSocket(syscall.AF_INET, syscall.SOCK_STREAM, 0)),
		"socket mptcp=" + result(makeSocket(syscall.AF_INET, syscall.SOCK_STREAM, ipprotoMPTCP)),
		"socketpair=" + result(err),
		"io_uring_setup=" + result(ring),
		"pair made before=" + result(throughPair(pair)),
	}
}

// makeSocket makes a socket and closes it.
func makeSocket(domain, typ, proto int) error {
	fd, err := syscall.Socket(domain, typ|syscall.SOCK_CLOEXEC, proto)
	if err == nil {
		syscall.Close(fd)
	}
	return err
}

// throughPair sends a byte from one end of the pair to the other.
func throughPair(pair [2]int) error {
	if _, err := syscall.Write(pair[0], []byte{'x'}); err != nil {
		return err
	}
	var b [1]byte
	if n, err := syscall.Read(pair[1], b[:]); err != nil || n != 1 || b[0] != 'x' {
		return fmt.Errorf("read %d bytes: %v", n, err)
	}
	return nil
}

// connectOnce connects the TCP socket fd to the address hostPort of the parent.
func connectOnce(fd int, hostPort string) error {
	_, p, err := net.SplitHostPort(hostPort)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		return err
	}
	return syscall.Connect(fd, &syscall.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}})
}

// connectAbstract makes a unix socket and connects it to the abstract name that
// the parent listens on. The socket is made after the restriction.
func connectAbstract(name string) error {
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	return syscall.Connect(fd, &syscall.SockaddrUnix{Name: name})
}

// spinAndCollect runs goroutines that spin without a call and so can be stopped
// only by the signal of an asynchronous preemption, and garbage collections that
// have to stop them. If a thread could not signal another, it would not end.
func spinAndCollect() string {
	var stop atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < runtime.GOMAXPROCS(0)*2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for stop.Load() == 0 {
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	for i := 0; i < 3; i++ {
		runtime.GC()
	}
	stop.Store(1)
	wg.Wait()
	return "ok"
}

// confined checks, on the thread of the calling goroutine (which must be locked
// to it), the things that do not depend on the others, for what the mode
// applies: a file outside TMPDIR cannot be read (Landlock), no socket can be
// made (seccomp), no_new_privs is set and no capability is left (the whole
// sandbox).
func confined(mode, outside string) string {
	if mode != "seccomp" {
		if _, err := os.ReadFile(outside); !errors.Is(err, syscall.EACCES) {
			return "read outside: " + result(err)
		}
	}
	if mode != "landlock" {
		if err := makeSocket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0); !errors.Is(err, syscall.EPERM) {
			return "socket: " + result(err)
		}
	}
	if mode != "sandbox" {
		return "ok"
	}
	if v, _, _ := syscall.Syscall6(syscall.SYS_PRCTL, prGetNoNewPrivs, 0, 0, 0, 0, 0); v != 1 {
		return "no_new_privs is not set"
	}
	return capsLeft()
}

// capsLeft reads the capability sets of the calling thread: "ok" when the
// effective, permitted and inheritable sets are empty and CAP_NET_BIND_SERVICE
// is not ambient.
func capsLeft() string {
	var header [8]byte // version, pid 0 (this thread)
	binary.NativeEndian.PutUint32(header[0:], linuxCapabilityVersion3)
	var data [24]byte // two words of effective, permitted and inheritable
	if _, _, e := syscall.Syscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&header[0])), uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return "capget: " + e.Error()
	}
	if data != [24]byte{} {
		return fmt.Sprintf("capabilities left: %x", data)
	}
	set, _, e := syscall.Syscall6(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientIsSet, capNetBindService, 0, 0, 0)
	if e != 0 || set != 0 {
		return fmt.Sprintf("ambient CAP_NET_BIND_SERVICE: %d, %v", set, e)
	}
	return "ok"
}
