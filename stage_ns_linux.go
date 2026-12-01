// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

// The mount namespace behind Policy.AllowMetadata.
//
// Landlock does not mediate chmod, utimensat, chown or the extended-attribute
// calls, so the stage filter refuses them outright. To let a worker use them
// on what it may write and on nothing else, the stage puts itself in a mount
// namespace of its own in which every mount is read-only except a bind mount
// of each writable path. The kernel then refuses those calls everywhere else,
// by path or by a descriptor opened in that namespace. Descriptors the host
// opened are dealt with separately (confineInheritedDescriptors).
//
// A Go program cannot enter a user namespace once it is running (it is
// already multi-threaded), so the stage starts itself again inside a new
// user and mount namespace and stays behind. The host started the outer
// stage and holds its process ID, so the outer stage stands in for the
// worker: it passes on the signals it is sent, and ends as the worker ended.
//
//	outer stage: starts the inner stage in the namespaces, passes signals
//	             on to it, waits, and exits or dies as it did
//	inner stage: makes the mounts read-only, gives up the capability it
//	             needed for that, then locks down and becomes the worker
//	             exactly as a stage without this does

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"nimbleterminal.dev/ntconfine/pkg/confine"
)

const (
	// stageNamespaceEnv marks the inner stage. It is a hint only, believed
	// for a policy with AllowMetadata and for the probe: the inner stage
	// checks for itself that it is where it should be.
	stageNamespaceEnv = "NTCONFINE_STAGE_NAMESPACE=1"
	// stageWorkerFDEnv names, for the inner stage, the descriptor on which
	// the outer stage holds the worker binary it checked.
	stageWorkerFDEnv = "NTCONFINE_STAGE_WORKER_FD"
	// stageProbeToken, in place of a spec, asks the stage to try the
	// namespace set-up and report whether it works here.
	stageProbeToken = "probe:metadata"

	sysMountSetattr = 442
	// The same numbers on amd64 and arm64.
	sysPidfdSendSignal = 424
	sysPidfdOpen       = 434
	atRecursive        = 0x8000
	mountAttrRdonly    = 0x1
	msBind             = 0x1000
	msRec              = 0x4000
	msPrivate          = 1 << 18
	stRdonly           = 0x1

	// The filesystems that hold a pipe made by pipe(2) and a socket: such a
	// descriptor names no file anyone else can reach.
	pipefsMagic = 0x50495045
	sockfsMagic = 0x534F434B

	capSysAdmin        = 21 // to change the mounts
	capSetpcap         = 8  // to empty the capability bounding set afterwards
	prCapbsetDrop      = 24
	prCapAmbient       = 47
	prCapAmbientClrAll = 4
	capabilityVersion3 = 0x20080522
)

// metadataHint is appended to refusals that an administrator can fix.
const metadataHint = "Policy.AllowMetadata needs an unprivileged user namespace with full rights inside it; " +
	"on Ubuntu 23.10 and later that takes an AppArmor profile for the stage binary (see SECURITY.md)"

// pinnedWorker is set in the inner stage: the worker binary as the outer
// stage opened it, after checking who owns it. Inside the user namespace
// every owner but the worker's own user, root included, appears as the
// overflow user, so the owner check cannot be repeated there; the other
// checks on the binary are.
//
// The path could have been made to name another file since the outer stage
// looked, so the allowance is for that one file, not for the path: st must be
// the file the outer stage holds open.
var pinnedWorker *os.File

func ownerCheckedOutsideNamespace(st os.FileInfo) bool {
	if pinnedWorker == nil {
		return false
	}
	pinned, err := pinnedWorker.Stat()
	if err != nil || !os.SameFile(pinned, st) {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	raw, err := os.ReadFile("/proc/sys/kernel/overflowuid")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(raw)) == fmt.Sprint(sys.Uid)
}

// pinWorkerBinary opens the worker binary in the outer stage, where owners
// can be told apart, and checks on the open file that the owner is this user
// or root. The descriptor it returns is inherited by the inner stage, which
// accepts an owner it cannot identify for that file only.
func pinWorkerBinary(resolved string) (int, error) {
	fd, err := syscall.Open(resolved, oPath|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return -1, fmt.Errorf("ntconfine: open worker binary %s: %w", resolved, err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	if euid := os.Geteuid(); st.Uid != uint32(euid) && st.Uid != 0 {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("ntconfine: binary %s has untrusted owner uid %d (want %d or 0)", resolved, st.Uid, euid)
	}
	return fd, nil
}

// adoptPinnedWorker takes over, in the inner stage, the descriptor the outer
// stage passed. Without one, no owner is taken on trust.
func adoptPinnedWorker() {
	for _, kv := range os.Environ() {
		if v, ok := strings.CutPrefix(kv, stageWorkerFDEnv+"="); ok {
			if fd, err := strconv.Atoi(v); err == nil && fd > 2 {
				pinnedWorker = os.NewFile(uintptr(fd), "worker binary")
			}
		}
	}
}

// releasePinnedWorker closes that descriptor once the worker binary has been
// checked. Nothing of it may reach the worker.
func releasePinnedWorker() {
	if pinnedWorker != nil {
		_ = pinnedWorker.Close()
		pinnedWorker = nil
	}
}

func inStageNamespace() bool {
	return slices.Contains(os.Environ(), stageNamespaceEnv)
}

// runInNamespace starts this program again, with the same arguments, inside
// a new user and mount namespace, sends it the spec, passes on the signals
// this process is sent, waits for it, and ends as it ended: with its exit
// status, or by the signal that killed it. token is the argument that
// carried the spec; it is replaced by the descriptor the inner stage reads
// the spec from. It returns only on failure. workerFD, if not negative, is the worker binary as
// pinWorkerBinary opened it; the inner stage inherits it at the same number.
func runInNamespace(args []string, token, encodedSpec string, workerFD int) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	var p [2]int
	if err := syscall.Pipe2(p[:], syscall.O_CLOEXEC); err != nil {
		return err
	}
	// The read end must survive the exec below, at its own number: the
	// descriptors the host passed (the worker's connection at 3, and any
	// others) pass through untouched, so nothing may be renumbered.
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(p[0]), syscall.F_SETFD, 0); errno != 0 {
		_ = syscall.Close(p[0])
		_ = syscall.Close(p[1])
		return errno
	}
	fdArg := fmt.Sprintf("fd:%d", p[0])
	argv := slices.Clone(os.Args)
	replaced := false
	for i := len(argv) - 1; i >= 1 && !replaced; i-- {
		switch argv[i] {
		case token:
			argv[i], replaced = fdArg, true
		case StageArg + "=" + token:
			argv[i], replaced = StageArg+"="+fdArg, true
		}
	}
	if !replaced {
		argv = []string{exe, StageArg, fdArg}
	}
	if encodedSpec == "" { // a probe carries no spec
		argv = slices.Clone(os.Args)
	}

	env := []string{stageNamespaceEnv}
	if workerFD >= 0 {
		env = append(env, fmt.Sprintf("%s=%d", stageWorkerFDEnv, workerFD))
	}
	uid, gid := os.Getuid(), os.Getgid()
	// From here a signal sent to this process is the worker's. Catching
	// starts before the worker exists, so that none is lost; a signal that
	// arrives first waits in the channel.
	sent := make(chan os.Signal, 64)
	signal.Notify(sent, signalsToPassOn()...)
	// Pdeathsig follows the thread that forked, so stay on it.
	runtime.LockOSThread()
	pid, err := syscall.ForkExec(exe, argv, &syscall.ProcAttr{
		Env:   env,
		Files: []uintptr{0, 1, 2},
		Sys: &syscall.SysProcAttr{
			Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
			// The worker keeps its own user and group numbers. Every other
			// owner appears as "nobody"; access is decided as before.
			UidMappings: []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
			// For the mount set-up only; the inner stage gives both up
			// before anything of the worker's runs.
			AmbientCaps: []uintptr{capSysAdmin, capSetpcap},
			Pdeathsig:   syscall.SIGKILL,
		},
	})
	if err != nil {
		_ = syscall.Close(p[0])
		_ = syscall.Close(p[1])
		return fmt.Errorf("%w: cannot create a user namespace: %v. %s", ErrUnavailable, err, metadataHint)
	}
	_ = syscall.Close(p[0])
	if encodedSpec != "" {
		_ = writeAllFD(p[1], encodedSpec)
	}
	_ = syscall.Close(p[1])
	// Hold nothing of the worker's: its connection to the host must close
	// when the worker ends, and each of its streams when the worker closes
	// it, not when this process does.
	closeWorkerDescriptors()
	detachStandardStreams()
	// A descriptor for the inner stage, so that a signal passed on after it
	// has been waited for cannot reach another process given its number.
	pidfd, _, errno := syscall.Syscall(sysPidfdOpen, uintptr(pid), 0, 0)
	if errno != 0 {
		os.Exit(1)
	}
	go func() {
		for sig := range sent {
			_, _, _ = syscall.Syscall6(sysPidfdSendSignal, pidfd, uintptr(sig.(syscall.Signal)), 0, 0, 0, 0)
		}
	}()
	for {
		var ws syscall.WaitStatus
		_, err := syscall.Wait4(pid, &ws, 0, nil)
		if err == syscall.EINTR {
			continue
		}
		switch {
		case err != nil:
			os.Exit(1)
		case ws.Exited():
			os.Exit(ws.ExitStatus())
		case ws.Signaled():
			dieBySignal(ws.Signal())
			os.Exit(128 + int(ws.Signal()))
		}
	}
}

// signalsToPassOn returns the signals the outer stage catches and sends on
// to the worker: every one a process can catch, but
//   - SIGCHLD, which is news of the worker itself, and SIGURG, which the Go
//     runtime sends its own threads;
//   - a signal this process was started ignoring (as under nohup). Catching
//     it would stop ignoring it, and the worker, which inherits that, is
//     to ignore it too.
//
// SIGKILL and SIGSTOP cannot be caught. SIGKILL ends this process and, by
// Pdeathsig, the worker with it. SIGSTOP stops this process only.
func signalsToPassOn() []os.Signal {
	var pass []os.Signal
	for n := syscall.Signal(1); n < 65; n++ {
		switch n {
		case syscall.SIGKILL, syscall.SIGSTOP, syscall.SIGCHLD, syscall.SIGURG, 32, 33: // 32 and 33 are the C library's own
			continue
		}
		if !signal.Ignored(n) {
			pass = append(pass, n)
		}
	}
	return pass
}

// detachStandardStreams points the outer stage's standard input, output and
// error at /dev/null. They are the worker's: held here as well, a stream the
// worker closed would stay open for the host until the worker exited.
func detachStandardStreams() {
	null, err := syscall.Open("/dev/null", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	for fd := 0; fd < 3; fd++ {
		if err != nil {
			_ = syscall.Close(fd)
		} else if null != fd {
			_ = syscall.Dup3(null, fd, 0)
		}
	}
	if err == nil && null > 2 {
		_ = syscall.Close(null)
	}
}

// dieBySignal ends this process by sig, as the kernel would have: the host,
// waiting for this process in the worker's place, then sees what happened to
// the worker. It returns only if that did not work.
//
// The Go runtime has a handler of its own for every signal, and would print
// a traceback for some. The signal's action is therefore set back to the
// default with the system call itself, the signal unblocked for this thread
// and sent to it. No core file is written: this process is not the one that
// failed.
func dieBySignal(sig syscall.Signal) {
	runtime.LockOSThread()
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})
	// struct sigaction as the kernel has it on amd64 and arm64; all zero is
	// SIG_DFL with no flags and an empty mask.
	var action struct {
		handler, flags, restorer uintptr
		mask                     uint64
	}
	const sigUnblock, setSize = 1, 8
	_, _, _ = syscall.RawSyscall6(syscall.SYS_RT_SIGACTION, uintptr(sig), uintptr(unsafe.Pointer(&action)), 0, setSize, 0, 0)
	set := uint64(1) << (uint(sig) - 1)
	_, _, _ = syscall.RawSyscall6(syscall.SYS_RT_SIGPROCMASK, sigUnblock, uintptr(unsafe.Pointer(&set)), 0, setSize, 0, 0)
	_ = syscall.Tgkill(os.Getpid(), syscall.Gettid(), sig)
}

func writeAllFD(fd int, s string) error {
	b := []byte(s)
	for len(b) > 0 {
		n, err := syscall.Write(fd, b)
		if n > 0 {
			b = b[n:]
		}
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// closeWorkerDescriptors closes every descriptor above stderr in the outer
// stage except anonymous runtime descriptors (such as Go's epoll and eventfd,
// whose mode carries no file type; closing them crashes sysmon while waiting).
func closeWorkerDescriptors() {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil || fd < 3 {
			continue
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT == 0 {
			continue
		}
		_ = syscall.Close(fd)
	}
}

func mountSetattr(path string, set, clr uint64, recursive bool) error {
	attr := struct{ set, clr, propagation, usernsFD uint64 }{set: set, clr: clr}
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	var flags uintptr
	if recursive {
		flags = atRecursive
	}
	const atFDCWD = ^uintptr(99) // -100
	if _, _, errno := syscall.Syscall6(sysMountSetattr, atFDCWD, uintptr(unsafe.Pointer(p)), flags, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0); errno != 0 {
		return errno
	}
	return nil
}

// bindsNeeded returns those of paths, each resolved and existing, that need a
// bind mount of their own to be writable: all but a path that lies inside
// another of them on the same mount, which the other's bind already covers,
// and a path given twice. Bound as well, the inner directory would be a
// mount point in the worker's namespace: it could not be renamed or removed,
// and nothing could be moved or linked across its edge. A path inside another
// but on a filesystem mounted there keeps its bind, since the outer one's
// does not make that filesystem writable. So does a path whose mount cannot
// be told, which mountID reports as false.
func bindsNeeded(paths []string, mountID func(path string) (int, bool)) []string {
	var needed []string
	for i, p := range paths {
		id, known := mountID(p)
		covered := false
		for j, q := range paths {
			switch {
			case i == j:
			case p == q:
				covered = covered || j < i
			case known && strings.HasPrefix(p, strings.TrimSuffix(q, "/")+"/"):
				if outer, ok := mountID(q); ok && outer == id {
					covered = true
				}
			}
		}
		if !covered {
			needed = append(needed, p)
		}
	}
	return needed
}

// mountIDOfPath returns the ID of the mount that holds path, as the kernel
// gives it for a descriptor that only names the file.
func mountIDOfPath(path string) (int, bool) {
	fd, err := syscall.Open(path, oPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return 0, false
	}
	defer func() { _ = syscall.Close(fd) }()
	data, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			id, err := strconv.Atoi(strings.TrimSpace(v))
			return id, err == nil
		}
	}
	return 0, false
}

func readOnly(path string) (bool, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return false, err
	}
	return st.Flags&stRdonly != 0, nil
}

// makeMountsReadOnly runs in the inner stage. It makes every mount this
// process can see read-only except a bind mount of each path in writable,
// and checks the result. keepProc leaves the proc filesystem as it was, for
// a policy that must write entries of its own process there.
func makeMountsReadOnly(writable []string, keepProc bool) error {
	// This must never run against the machine's own mount table. A user
	// namespace made for this stage maps exactly one user; the initial one
	// maps them all. In anything else the stage is somewhere it does not
	// understand and touches nothing.
	raw, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return err
	}
	if want := fmt.Sprintf("%d %d 1", os.Getuid(), os.Getuid()); strings.Join(strings.Fields(string(raw)), " ") != want {
		return fmt.Errorf("%w: the stage is not in a user namespace of its own (uid map %q)", ErrUnavailable, strings.TrimSpace(string(raw)))
	}
	refused := func(what string, err error) error {
		return fmt.Errorf("%w: %s: %v. %s", ErrUnavailable, what, err, metadataHint)
	}
	// Nothing done here may reach another mount namespace.
	if err := syscall.Mount("", "/", "", msRec|msPrivate, ""); err != nil {
		return refused("cannot make the mounts private", err)
	}
	var existing []string
	for _, p := range writable {
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			p = resolved
		}
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
			continue // as with Landlock, a path that does not exist grants nothing
		}
		existing = append(existing, p)
	}
	// Which need a mount is decided before any is made: each bind changes
	// which mount the paths under it are on.
	binds := bindsNeeded(existing, mountIDOfPath)
	for _, p := range binds {
		if err := syscall.Mount(p, p, "", msBind|msRec, ""); err != nil {
			return refused("cannot bind "+p, err)
		}
	}
	if err := mountSetattr("/", mountAttrRdonly, 0, true); err != nil {
		return refused("cannot make the mounts read-only", err)
	}
	if keepProc {
		binds = append(binds, "/proc")
	}
	// Not recursive: a filesystem mounted inside a writable path stays
	// read-only unless it is listed itself.
	for _, p := range binds {
		if err := mountSetattr(p, 0, mountAttrRdonly, false); err != nil {
			return refused("cannot make "+p+" writable again", err)
		}
	}
	if ro, err := readOnly("/"); err != nil || !ro {
		return fmt.Errorf("ntconfine: the root mount is not read-only after set-up (%v)", err)
	}
	for _, p := range binds {
		if ro, err := readOnly(p); err != nil || ro {
			return fmt.Errorf("ntconfine: %s is not writable after set-up (%v)", p, err)
		}
	}
	// A bind mount placed over the working directory leaves this process's
	// cwd on the read-only mount underneath until it is resolved again from /.
	if len(binds) > 0 {
		if cwd, err := os.Getwd(); err == nil {
			_ = os.Chdir(cwd)
		}
	}
	return nil
}

// confineInheritedDescriptors deals with the descriptors the host passed to
// the worker, which the read-only mounts do not cover. A mount is read-only
// in this namespace; a descriptor opened outside it points at the host's
// mount, which is not, and Landlock does not mediate fchmod, fchown, futimens
// or fsetxattr. Left alone, a worker could change the metadata of a file the
// host handed it, and from a directory descriptor that of any file the user
// owns (fchmodat with a path through "..").
//
// So:
//   - a pipe made by pipe(2), a socket and an anonymous descriptor (epoll,
//     eventfd) name no file and stay;
//   - a named pipe, or a socket's file opened by its path, is a file like
//     any other: the two are told apart by the filesystem they are on;
//   - a directory is always refused, even on a read-only mount: relative
//     lookup from it (".." or a submount) walks the host's mount table and
//     can cross onto a writable host mount;
//   - a non-directory on a read-only mount stays;
//   - a regular file with no name left (a memfd, an unlinked file) stays: its
//     metadata is nothing to anyone else;
//   - /dev/null, the default standard input, is opened again inside the
//     namespace, where its mount is read-only;
//   - anything else (a named file or another device) is refused.
//
// It must run after makeMountsReadOnly. It cannot see a descriptor the
// worker is sent later over a socket (SCM_RIGHTS); a host must not send one
// under this policy.
func confineInheritedDescriptors() error {
	var null syscall.Stat_t
	if err := syscall.Stat("/dev/null", &null); err != nil || null.Mode&syscall.S_IFMT != syscall.S_IFCHR {
		return fmt.Errorf("ntconfine: /dev/null is not a device in the worker's namespace (%v)", err)
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err == syscall.EBADF {
			continue // the descriptor that listed the directory, closed since
		} else if err != nil {
			return fmt.Errorf("ntconfine: descriptor %d: %w", fd, err)
		}
		kind := st.Mode & syscall.S_IFMT
		if kind == 0 {
			continue
		}
		var fs syscall.Statfs_t
		if err := syscall.Fstatfs(fd, &fs); err != nil {
			return fmt.Errorf("ntconfine: descriptor %d: %w", fd, err)
		}
		switch {
		case kind == syscall.S_IFIFO && fs.Type == pipefsMagic:
		case kind == syscall.S_IFSOCK && fs.Type == sockfsMagic:
		case kind != syscall.S_IFDIR && fs.Flags&stRdonly != 0:
		case kind == syscall.S_IFREG && st.Nlink == 0:
		case kind == syscall.S_IFCHR && st.Rdev == null.Rdev:
			if err := reopenDevNull(fd); err != nil {
				return fmt.Errorf("ntconfine: descriptor %d: reopening /dev/null: %w", fd, err)
			}
		default:
			name, _ := os.Readlink("/proc/self/fd/" + e.Name())
			what := "file"
			switch kind {
			case syscall.S_IFDIR:
				what = "directory"
			case syscall.S_IFCHR, syscall.S_IFBLK:
				what = "device"
			case syscall.S_IFIFO:
				what = "named pipe"
			case syscall.S_IFSOCK:
				what = "socket file"
			}
			return fmt.Errorf("ntconfine: descriptor %d is a %s the host opened (%s). Policy.AllowMetadata confines metadata changes "+
				"with read-only mounts, which do not cover it: pass the worker a path to open, an unnamed pipe or a socket instead", fd, what, name)
		}
	}
	return nil
}

// reopenDevNull replaces fd, which is /dev/null opened outside this mount
// namespace, with /dev/null opened inside it, keeping its access mode and
// its close-on-exec flag.
func reopenDevNull(fd int) error {
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFL, 0)
	if errno != 0 {
		return errno
	}
	fdFlags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if errno != 0 {
		return errno
	}
	inside, err := syscall.Open("/dev/null", int(flags)&syscall.O_ACCMODE|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(inside) }()
	var keep int
	if fdFlags&syscall.FD_CLOEXEC != 0 {
		keep = syscall.O_CLOEXEC
	}
	return syscall.Dup3(inside, fd, keep)
}

// dropCapabilities gives up, on every thread and for good, every capability
// (the ones the mount set-up needed, and any a host running as root passed
// on), and checks that none is left.
//
// Emptying the bounding set needs CAP_SETPCAP; boundingSetRequired makes its
// absence an error, as in the inner stage, which holds it. A process without
// it has nothing there it could use: once its permitted and inheritable sets
// are empty and no_new_privs is set, execve cannot raise them again, not even
// for uid 0.
func dropCapabilities(boundingSetRequired bool) error {
	if _, _, errno := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClrAll, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("clear ambient capabilities: %w", errno)
	}
drop:
	for c := uintptr(0); c < 64; c++ {
		switch _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prCapbsetDrop, c, 0); {
		case errno == 0, errno == syscall.EINVAL: // EINVAL: a capability number this kernel does not have
		case errno == syscall.EPERM && !boundingSetRequired:
			break drop // no CAP_SETPCAP; see above
		default:
			return fmt.Errorf("drop capability %d from the bounding set: %w", c, errno)
		}
	}
	hdr := struct {
		version uint32
		pid     int32
	}{version: capabilityVersion3}
	var data [2]struct{ effective, permitted, inheritable uint32 }
	if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)), 0); errno != 0 {
		return fmt.Errorf("capset: %w", errno)
	}
	data[0].effective, data[0].permitted = ^uint32(0), ^uint32(0)
	if _, _, errno := syscall.Syscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)), 0); errno != 0 {
		return fmt.Errorf("capget: %w", errno)
	}
	for _, d := range data {
		if d.effective|d.permitted|d.inheritable != 0 {
			return errors.New("ntconfine: capabilities remain after dropping them")
		}
	}
	return nil
}

// runStageProbe is the inner stage's answer to stageProbeToken: it tries the
// set-up with nothing writable and exits 0 if it worked.
func runStageProbe() error {
	if err := makeMountsReadOnly(nil, false); err != nil {
		return err
	}
	if err := dropCapabilities(true); err != nil {
		return err
	}
	os.Exit(0)
	return nil
}

// metadataProbes holds the stage command lines that have answered yes.
var metadataProbes sync.Map

// metadataProbeTimeout is how long MetadataAvailable waits for the stage.
var metadataProbeTimeout = 10 * time.Second

// MetadataAvailable reports whether a worker started with cfg's stage can be
// given Policy.AllowMetadata on this machine: nil if so, otherwise an error
// wrapping ErrUnavailable that says what stopped it. It runs the stage to
// find out, waiting ten seconds at most. A yes is remembered. A no is not,
// so it costs one run of the stage each time: what stopped it (an AppArmor
// profile, a sysctl) can be put right while the host runs. StartHelper and
// Command call it for a policy that sets AllowMetadata.
//
// If cfg's policy would let a worker change the stage, the stage is not run
// and the error is the one StartHelper gives for that policy
// (Policy.CheckOutsideWritePaths), which does not wrap ErrUnavailable. That
// is asked every time, whatever an earlier call remembers.
func MetadataAvailable(cfg HelperConfig) error {
	if !Available() {
		return ErrUnavailable
	}
	if err := stageOutsideWritePaths(cfg); err != nil {
		return err
	}
	return probeMetadata(cfg)
}

// probeMetadata is MetadataAvailable for a caller that has already checked
// cfg's policy against the stage (stageOutsideWritePaths).
func probeMetadata(cfg HelperConfig) error {
	if !Available() {
		return ErrUnavailable
	}
	stagePath, err := stageVerified(cfg)
	if err != nil {
		return err
	}
	if stageIsSelf(stagePath) && cgoLinked() {
		return ErrCgoStage
	}
	key := stagePath + "\x00" + strings.Join(cfg.StageArgs, "\x00")
	if _, ok := metadataProbes.Load(key); ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), metadataProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, stagePath, append(slices.Clone(cfg.StageArgs), StageArg, stageProbeToken)...)
	cmd.Env = []string{}
	// A host that is its own stage may report on either stream.
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stderr, &stderr
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%w: the stage did not answer within %v whether Policy.AllowMetadata works here", ErrUnavailable, metadataProbeTimeout)
		}
		detail := confine.SanitizeTerminalText(stderr.String())
		if detail == "" {
			detail = err.Error()
		}
		return fmt.Errorf("%w: %s", ErrUnavailable, strings.TrimPrefix(detail, ErrUnavailable.Error()+": "))
	}
	metadataProbes.Store(key, true)
	return nil
}
