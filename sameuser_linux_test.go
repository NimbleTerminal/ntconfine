// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const (
	sameUserMarker        = "nt-helper-sameuser"
	sameUserExitMarker    = "nt-helper-sameuser-exit"
	sameUserOutsideMarker = "nt-helper-sameuser-outside"
)

func init() {
	if len(os.Args) >= 2 && os.Args[1] == sameUserMarker {
		sameUserWorker(os.Args[2:])
		os.Exit(0)
	}
	if len(os.Args) >= 2 && os.Args[1] == sameUserExitMarker {
		os.Exit(0)
	}
	if len(os.Args) >= 2 && os.Args[1] == sameUserOutsideMarker {
		// An unconfined process of the same user. It says when it is
		// running and waits until its standard input closes.
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
}

// startOutside starts this test binary as an unconfined process of the same
// user and returns its process ID once it is running. A Go program raises its
// own open-file limit as it starts, so its limits are only worth reading
// after that.
func startOutside(t *testing.T, exe string) int {
	t.Helper()
	cmd := exec.Command(exe, sameUserOutsideMarker)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	})
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("the outside process did not start: %q, %v", line, err)
	}
	return cmd.Process.Pid
}

// openQueue opens the named POSIX message queue, as mq_open(3) does for the
// name with a slash in front, and closes it again.
func openQueue(name string, flags int) syscall.Errno {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return syscall.EINVAL
	}
	fd, _, e := syscall.Syscall6(syscall.SYS_MQ_OPEN, uintptr(unsafe.Pointer(p)), uintptr(flags), 0o600, 0, 0, 0)
	if e == 0 {
		_ = syscall.Close(int(fd))
	}
	return e
}

// removeQueue removes the named POSIX message queue.
func removeQueue(name string) {
	if p, err := syscall.BytePtrFromString(name); err == nil {
		_, _, _ = syscall.Syscall(syscall.SYS_MQ_UNLINK, uintptr(unsafe.Pointer(p)), 0, 0)
	}
}

// sameUserWorker runs inside the confined worker. args[0] is the PID of an
// unconfined process of the same user and args[1] the name of a POSIX
// message queue of the host's. Each line is "name=errno", where "ok" means
// the call succeeded.
func sameUserWorker(args []string) {
	conn := WorkerConn()
	defer func() { _ = conn.Close() }()
	report := func(name string, errno syscall.Errno) {
		v := "ok"
		if errno != 0 {
			v = errno.Error()
		}
		_, _ = fmt.Fprintf(conn, "%s=%s\n", name, v)
	}
	outside, _ := strconv.Atoi(args[0])

	// Lowering another process's limits; a CPU limit of 1 s would kill it.
	lim := [2]uint64{17, 17}
	_, _, e := syscall.RawSyscall6(syscall.SYS_PRLIMIT64, uintptr(outside), uintptr(syscall.RLIMIT_NOFILE), uintptr(unsafe.Pointer(&lim)), 0, 0, 0)
	report("prlimit_outside", e)
	var old [2]uint64
	_, _, e = syscall.RawSyscall6(syscall.SYS_PRLIMIT64, uintptr(outside), uintptr(syscall.RLIMIT_NOFILE), 0, uintptr(unsafe.Pointer(&old)), 0, 0)
	report("prlimit_outside_read", e)
	// Its own limits, both ways a process asks for them.
	_, _, e = syscall.RawSyscall6(syscall.SYS_PRLIMIT64, 0, uintptr(syscall.RLIMIT_NOFILE), 0, uintptr(unsafe.Pointer(&old)), 0, 0)
	report("prlimit_self_pid0", e)
	_, _, e = syscall.RawSyscall6(syscall.SYS_PRLIMIT64, uintptr(os.Getpid()), uintptr(syscall.RLIMIT_NOFILE), 0, uintptr(unsafe.Pointer(&old)), 0, 0)
	report("prlimit_self_pid", e)
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err == nil {
		report("setrlimit_self", 0)
	} else {
		_, _ = fmt.Fprintf(conn, "setrlimit_self=%v\n", err)
	}

	// System V shared memory is reachable by every process of the user.
	_, _, e = syscall.Syscall(syscall.SYS_SHMGET, 0 /* IPC_PRIVATE */, 4096, 0o1000|0o600)
	report("shmget", e)

	// POSIX message queues are found by name and allowed by user and mode
	// alone: removing the host's queue, and making one of its own.
	hostQueue, _ := syscall.BytePtrFromString(args[1])
	_, _, e = syscall.Syscall(syscall.SYS_MQ_UNLINK, uintptr(unsafe.Pointer(hostQueue)), 0, 0)
	report("mq_unlink", e)
	ownQueue, _ := syscall.BytePtrFromString(args[1] + "-worker")
	_, _, e = syscall.Syscall6(syscall.SYS_MQ_OPEN, uintptr(unsafe.Pointer(ownQueue)), uintptr(syscall.O_CREAT|syscall.O_RDWR), 0o600, 0, 0, 0)
	report("mq_open", e)

	// A process made with CLONE_PARENT would be the host's child.
	exe, _ := os.Executable()
	_, err := syscall.ForkExec(exe, []string{exe, sameUserExitMarker}, &syscall.ProcAttr{
		Env: []string{}, Files: []uintptr{0, 1, 2}, Sys: &syscall.SysProcAttr{Cloneflags: syscall.CLONE_PARENT},
	})
	if errno, ok := err.(syscall.Errno); ok || err == nil {
		report("clone_parent", errno)
	} else {
		_, _ = fmt.Fprintf(conn, "clone_parent=%v\n", err)
	}

	// Making the outside process a descriptor's owner, so that the
	// descriptor's signals go to it: three ways.
	var p [2]int
	if err := syscall.Pipe(p[:]); err != nil {
		_, _ = fmt.Fprintf(conn, "pipe=%v\n", err)
	}
	_, _, e = syscall.Syscall(syscall.SYS_FCNTL, uintptr(p[0]), fSetown, uintptr(outside))
	report("fsetown", e)
	ownerEx := struct{ kind, pid int32 }{1 /* F_OWNER_PID */, int32(outside)}
	_, _, e = syscall.Syscall(syscall.SYS_FCNTL, uintptr(p[0]), fSetownEx, uintptr(unsafe.Pointer(&ownerEx)))
	report("fsetown_ex", e)
	ownerPID := int32(outside)
	// A socket ioctl: on the worker's connection, at fd 3 by the contract.
	_, _, e = syscall.Syscall(syscall.SYS_IOCTL, 3, ioctlFioSetown, uintptr(unsafe.Pointer(&ownerPID)))
	report("fiosetown", e)

	hdr := struct {
		version uint32
		pid     int32
	}{version: capabilityVersion3}
	var data [2]struct{ effective, permitted, inheritable uint32 }
	_, _, e = syscall.RawSyscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)), 0)
	_, _, ambient := syscall.RawSyscall6(syscall.SYS_PRCTL, prCapAmbient, 3 /* PR_CAP_AMBIENT_IS_SET */, capSysAdmin, 0, 0, 0)
	_, _ = fmt.Fprintf(conn, "caps=%08x%08x/%08x%08x/%08x%08x ambient_sys_admin=%d capget=%v\n",
		data[1].effective, data[0].effective, data[1].permitted, data[0].permitted, data[1].inheritable, data[0].inheritable, ambient, e)
	_, _ = fmt.Fprintln(conn, "done")
}

// A worker under the default policy cannot reach another process of its
// user through the interfaces that the kernel guards by user alone and
// Landlock does not mediate, and it holds no capability whoever the host
// runs as. Run as root (task test-sandbox-linux) the capability check is the
// one that matters.
func TestWorkerCannotReachOtherProcessesOfItsUser(t *testing.T) {
	if !Available() {
		if os.Getenv("NT_REQUIRE_SANDBOX") == "1" {
			t.Fatal("OS enforcement unavailable here (NT_REQUIRE_SANDBOX=1)")
		}
		t.Skip("OS enforcement unavailable here")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	outside := startOutside(t, exe)
	var before [2]uint64
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRLIMIT64, uintptr(outside), uintptr(syscall.RLIMIT_NOFILE), 0, uintptr(unsafe.Pointer(&before)), 0, 0); e != 0 {
		t.Fatal(e)
	}

	// A message queue of the host's. A kernel built without them says so,
	// and then only the worker's own calls are checked.
	queue := fmt.Sprintf("ntconfine-test-%d", os.Getpid())
	haveQueues := false
	switch e := openQueue(queue, syscall.O_CREAT|syscall.O_EXCL|syscall.O_RDWR); e {
	case 0:
		haveQueues = true
		t.Cleanup(func() { removeQueue(queue); removeQueue(queue + "-worker") })
	case syscall.ENOSYS:
		t.Log("this kernel has no POSIX message queues")
	default:
		t.Fatalf("mq_open: %v", e)
	}

	h, err := StartHelper(HelperConfig{Policy: DefaultPolicy(exe), WorkerPath: exe, StagePath: exe,
		WorkerArgs: []string{sameUserMarker, strconv.Itoa(outside), queue}})
	if err != nil {
		t.Fatalf("StartHelper: %v", err)
	}
	defer func() { _ = h.Close() }()
	_ = h.Conn.(*os.File).SetReadDeadline(time.Now().Add(20 * time.Second))
	got := map[string]string{}
	sc := bufio.NewScanner(h.Conn)
	finished := false
	for sc.Scan() {
		if sc.Text() == "done" {
			finished = true
			break
		}
		name, value, _ := strings.Cut(sc.Text(), "=")
		got[name] = value
	}
	if !finished {
		t.Fatalf("worker ended early (%v); got %v; stderr %q", sc.Err(), got, h.Stderr())
	}
	refused := syscall.EPERM.Error()
	// Below Landlock ABI 6 nothing would keep a descriptor's signals inside
	// the sandbox, so the filter refuses setting an owner; from ABI 6 the
	// kernel's signal scope does, and setting one is harmless.
	owner := "ok"
	if !Probe().Signals {
		owner = refused
	}
	for name, want := range map[string]string{
		"prlimit_outside": refused, "prlimit_outside_read": refused,
		"prlimit_self_pid0": "ok", "prlimit_self_pid": refused, "setrlimit_self": "ok",
		"shmget": refused, "mq_unlink": refused, "mq_open": refused, "clone_parent": refused,
		"fsetown": owner, "fsetown_ex": owner, "fiosetown": owner,
	} {
		if got[name] != want {
			t.Errorf("%s = %q, want %q (all: %v)", name, got[name], want, got)
		}
	}
	var after [2]uint64
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRLIMIT64, uintptr(outside), uintptr(syscall.RLIMIT_NOFILE), 0, uintptr(unsafe.Pointer(&after)), 0, 0); e != 0 {
		t.Fatal(e)
	}
	if after != before {
		t.Errorf("the worker changed an outside process's RLIMIT_NOFILE from %v to %v", before, after)
	}
	if haveQueues {
		if e := openQueue(queue, syscall.O_RDONLY); e != 0 {
			t.Errorf("the worker removed the host's message queue: opening it now gives %v", e)
		}
		if e := openQueue(queue+"-worker", syscall.O_RDONLY); e != syscall.ENOENT {
			t.Errorf("the worker made a message queue: opening it gives %v, want %v", e, syscall.ENOENT)
		}
	}
	if want := "0000000000000000/0000000000000000/0000000000000000 ambient_sys_admin=0 capget=errno 0"; got["caps"] != want {
		t.Errorf("worker capabilities (effective/permitted/inheritable) = %q, want %q (host euid %d)", got["caps"], want, os.Geteuid())
	}
}
