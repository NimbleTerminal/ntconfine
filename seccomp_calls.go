// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"fmt"
	"slices"
)

// This file is the single source of truth for the Linux seccomp deny list. It
// has no build constraint so every platform can check it and render it into
// SECURITY.md (see securitydoc_test.go and `task security-doc`).

// deniedGroup is a documented category of syscalls denied with EPERM.
type deniedGroup struct {
	Title string
	Calls []string
}

// deniedGroups lists every syscall a confined worker may not invoke after the
// stage locks down. clone3 is deliberately absent: it returns ENOSYS so glibc
// >= 2.34 pthread_create falls back to clone(2), whose flags are inspected.
// execve stays allowed so the stage can exec the worker; Landlock restricts
// execution to Policy.ExecPaths. tgkill and tkill are filtered by PID instead.
var deniedGroups = []deniedGroup{
	{"Network and IPC", []string{
		"socket", "openat2",
	}},
	{"Cross-process signals and FD/memory inspection", []string{
		"kill", "rt_sigqueueinfo", "rt_tgsigqueueinfo", "pidfd_send_signal",
		"pidfd_open", "pidfd_getfd", "process_vm_readv", "process_vm_writev",
		"process_madvise", "ptrace", "kcmp",
	}},
	{"Namespaces, mounts, and root changes", []string{
		"unshare", "setns", "mount", "umount2", "pivot_root", "chroot",
		"open_tree", "move_mount", "fsopen", "fsconfig", "fsmount", "fspick",
		"mount_setattr", "open_tree_attr",
	}},
	// System V IPC objects are found by number and allowed by user and mode
	// alone; Landlock does not mediate them. A worker could otherwise read,
	// change or remove the shared memory, semaphores and message queues of
	// every process of its user.
	{"System V IPC, shared by every process of the same user", []string{
		"shmget", "shmat", "shmctl", "shmdt",
		"semget", "semop", "semtimedop", "semctl",
		"msgget", "msgsnd", "msgrcv", "msgctl",
	}},
	// POSIX message queues are found by name and allowed by user and mode
	// alone. Landlock refuses opening one, but only after a new one has been
	// made, and it does not mediate removing one: a worker could otherwise
	// remove the queues of every process of its user and leave its own.
	{"POSIX message queues, shared by every process of the same user", []string{
		"mq_open", "mq_unlink", "mq_timedsend", "mq_timedreceive", "mq_notify", "mq_getsetattr",
	}},
	{"Kernel attack surface and keyrings", []string{
		"init_module", "finit_module", "bpf",
		"io_uring_setup", "io_uring_enter", "io_uring_register", // route around socket filter and Landlock
		"userfaultfd", "perf_event_open", "kexec_load", "kexec_file_load",
		"keyctl", "add_key", "request_key",
	}},
	// These mutate file metadata without opening the file, which Landlock
	// cannot mediate. The filter allows what it does not list, so every call
	// a new kernel adds to this family has to be added here: setxattrat and
	// removexattrat came with Linux 6.13, file_setattr with 6.17.
	{"Filesystem metadata mutation", []string{
		"truncate",
		"chmod", "fchmod", "fchmodat", "fchmodat2",
		"chown", "lchown", "fchown", "fchownat",
		"utime", "utimes", "futimesat", "utimensat",
		"setxattr", "lsetxattr", "fsetxattr", "setxattrat",
		"removexattr", "lremovexattr", "fremovexattr", "removexattrat",
		"file_setattr", // FS_IOC_FSSETXATTR, which the ioctl filter refuses, by path
	}},
}

// syscallAbsent names legacy syscalls that do not exist on an architecture, so
// a name missing from syscallTable is a hard error rather than a silent gap.
var syscallAbsent = map[string][]string{
	"arm64": {"open", "creat", "chmod", "chown", "lchown", "utime", "utimes", "futimesat"},
}

// newestReviewedSyscall is the highest syscall number, on both
// architectures, that this filter was written against: rseq_slice_yield
// (Linux 7.1). The filter allows what it does not list, so a call a newer
// kernel adds would be allowed without anyone having looked at it; every
// number above this returns ENOSYS instead, as on a kernel without it. Raise
// it only after reading what the new calls do and listing any that must be
// refused.
const newestReviewedSyscall = 471

// syscallTable maps syscall names to numbers per GOARCH, from
// arch/x86/entry/syscalls/syscall_64.tbl and asm-generic/unistd.h.
var syscallTable = map[string]map[string]uintptr{
	"amd64": {
		"open": 2, "ioctl": 16, "shmget": 29, "shmat": 30, "shmctl": 31,
		"socket": 41, "connect": 42, "bind": 49,
		"listen": 50, "socketpair": 53, "clone": 56, "kill": 62,
		"semget": 64, "semop": 65, "semctl": 66, "shmdt": 67, "msgget": 68,
		"msgsnd": 69, "msgrcv": 70, "msgctl": 71, "fcntl": 72, "truncate": 76,
		"creat": 85, "chmod": 90, "fchmod": 91, "chown": 92, "fchown": 93,
		"lchown": 94, "ptrace": 101, "rt_sigqueueinfo": 129, "utime": 132,
		"pivot_root": 155, "chroot": 161, "mount": 165, "umount2": 166,
		"init_module": 175, "setxattr": 188, "lsetxattr": 189, "fsetxattr": 190,
		"removexattr": 197, "lremovexattr": 198, "fremovexattr": 199,
		"tkill": 200, "semtimedop": 220, "tgkill": 234, "utimes": 235,
		"mq_open": 240, "mq_unlink": 241, "mq_timedsend": 242, "mq_timedreceive": 243,
		"mq_notify": 244, "mq_getsetattr": 245, "kexec_load": 246,
		"add_key": 248, "request_key": 249, "keyctl": 250, "openat": 257,
		"fchownat": 260, "futimesat": 261, "fchmodat": 268, "unshare": 272,
		"utimensat": 280, "rt_tgsigqueueinfo": 297, "perf_event_open": 298, "prlimit64": 302,
		"setns": 308, "process_vm_readv": 310, "process_vm_writev": 311,
		"kcmp": 312, "finit_module": 313, "seccomp": 317,
		"kexec_file_load": 320, "bpf": 321, "userfaultfd": 323,
		"pidfd_send_signal": 424, "io_uring_setup": 425, "io_uring_enter": 426,
		"io_uring_register": 427, "open_tree": 428, "move_mount": 429,
		"fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433,
		"pidfd_open": 434, "clone3": 435, "openat2": 437, "pidfd_getfd": 438,
		"process_madvise": 440, "mount_setattr": 442, "fchmodat2": 452,
		"setxattrat": 463, "removexattrat": 466, "open_tree_attr": 467,
		"file_setattr": 469,
	},
	"arm64": {
		"setxattr": 5, "lsetxattr": 6, "fsetxattr": 7, "removexattr": 14,
		"lremovexattr": 15, "fremovexattr": 16, "fcntl": 25, "ioctl": 29, "umount2": 39,
		"mount": 40, "pivot_root": 41, "truncate": 45, "chroot": 51,
		"fchmod": 52, "fchmodat": 53, "fchownat": 54, "fchown": 55,
		"openat": 56, "utimensat": 88, "unshare": 97, "kexec_load": 104,
		"init_module": 105, "ptrace": 117, "kill": 129, "tkill": 130,
		"tgkill": 131, "rt_sigqueueinfo": 138, "socket": 198, "socketpair": 199, "bind": 200,
		"listen": 201, "connect": 203, "add_key": 217,
		"mq_open": 180, "mq_unlink": 181, "mq_timedsend": 182, "mq_timedreceive": 183,
		"mq_notify": 184, "mq_getsetattr": 185,
		"msgget": 186, "msgctl": 187, "msgrcv": 188, "msgsnd": 189,
		"semget": 190, "semctl": 191, "semtimedop": 192, "semop": 193,
		"shmget": 194, "shmctl": 195, "shmat": 196, "shmdt": 197,
		"request_key": 218, "keyctl": 219, "clone": 220,
		"rt_tgsigqueueinfo": 240, "perf_event_open": 241, "prlimit64": 261, "setns": 268,
		"process_vm_readv": 270, "process_vm_writev": 271, "kcmp": 272,
		"finit_module": 273, "seccomp": 277, "bpf": 280, "userfaultfd": 282,
		"kexec_file_load":   294,
		"pidfd_send_signal": 424, "io_uring_setup": 425, "io_uring_enter": 426,
		"io_uring_register": 427, "open_tree": 428, "move_mount": 429,
		"fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433,
		"pidfd_open": 434, "clone3": 435, "openat2": 437, "pidfd_getfd": 438,
		"process_madvise": 440, "mount_setattr": 442, "fchmodat2": 452,
		"setxattrat": 463, "removexattrat": 466, "open_tree_attr": 467,
		"file_setattr": 469,
	},
}

// noSyscall marks a syscall that does not exist on the target architecture.
const noSyscall = ^uint32(0)

// syscallNR returns the number of the named syscall on arch. ok is false with
// a nil error when the syscall is known not to exist there; an unknown
// architecture or an unlisted name is an error.
func syscallNR(arch, name string) (nr uintptr, ok bool, err error) {
	table, found := syscallTable[arch]
	if !found {
		return 0, false, fmt.Errorf("ntconfine: no syscall table for GOARCH %q", arch)
	}
	if nr, found = table[name]; found {
		return nr, true, nil
	}
	for _, absent := range syscallAbsent[arch] {
		if absent == name {
			return 0, false, nil
		}
	}
	return 0, false, fmt.Errorf("ntconfine: syscall %q has no number for GOARCH %q", name, arch)
}

// deniedSyscalls resolves deniedGroups to syscall numbers for arch.
func deniedSyscalls(arch string) ([]uintptr, error) {
	var out []uintptr
	for _, g := range deniedGroups {
		for _, name := range g.Calls {
			nr, ok, err := syscallNR(arch, name)
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, nr)
			}
		}
	}
	return out, nil
}

// filterSyscalls holds the syscalls the seccomp program inspects by argument.
type filterSyscalls struct {
	clone, clone3, open, openat, ioctl, tgkill, tkill uint32
}

// argFilteredSyscalls resolves the argument-inspected syscalls for arch. Only
// open may be absent (noSyscall); every other one is required.
func argFilteredSyscalls(arch string) (filterSyscalls, error) {
	var f filterSyscalls
	for _, e := range []struct {
		name     string
		dst      *uint32
		optional bool
	}{
		{"clone", &f.clone, false},
		{"clone3", &f.clone3, false},
		{"open", &f.open, true},
		{"openat", &f.openat, false},
		{"ioctl", &f.ioctl, false},
		{"tgkill", &f.tgkill, false},
		{"tkill", &f.tkill, false},
	} {
		nr, ok, err := syscallNR(arch, e.name)
		switch {
		case err != nil:
			return f, err
		case ok:
			*e.dst = uint32(nr)
		case e.optional:
			*e.dst = noSyscall
		default:
			return f, fmt.Errorf("ntconfine: required syscall %q is absent for GOARCH %q", e.name, arch)
		}
	}
	return f, nil
}

// Linux errno values returned by the filter, spelled out so the program can be
// built and simulated on any host OS.
const (
	linuxEPERM  = 1
	linuxENOSYS = 38
)

// buildSeccompProgram compiles the stage filter for goarch from deniedGroups
// and the argument-inspected syscalls above.
// filterOptions are the ways a policy loosens the stage filter.
type filterOptions struct {
	// unixStream lets the worker create Unix stream sockets, for a policy
	// with a proxy socket.
	unixStream bool
	// unixSeqpacket lets the worker create Unix sequenced-packet sockets.
	// The NVIDIA library creates one while starting, to look for its
	// optional process-sharing daemon, and fails outright if it cannot.
	unixSeqpacket bool
	// truncate leaves truncate(2) and O_TRUNC to Landlock.
	truncate bool
	// metadata stops refusing the calls that change a file's mode, times,
	// owner and extended attributes. The caller must have made every mount
	// but the writable paths read-only first.
	metadata bool
	// signals leaves kill, tgkill and tkill to Landlock's signal scope,
	// which keeps them inside the worker's own sandbox. The caller must
	// have that scope in force.
	signals bool
	// signalScope says that Landlock's signal scope is in force (ABI 6 and
	// later), which also keeps a signal sent through a descriptor's owner
	// (F_SETOWN, O_ASYNC) inside the sandbox. Without it the filter refuses
	// setting an owner: the kernel would otherwise deliver any signal,
	// SIGKILL included, to any process of the same user.
	signalScope bool
}

// ownerCommands and ownerIoctls set the process that a descriptor's signals
// are sent to. They are refused where Landlock cannot scope those signals.
var (
	ownerCommands = []uint32{fSetown, fSetownEx}
	ownerIoctls   = []uint32{ioctlFioSetown, ioctlSiocSpgrp}
)

// deniedIoctls are the ioctl(2) request codes refused under every policy:
// they change inode flags on a descriptor opened only for reading, which
// Landlock does not mediate, or inject input into a terminal.
var deniedIoctls = []uint32{ioctlFsSetFlags64, ioctlFsSetFlags32, ioctlFsSetXattr, ioctlTiocsti}

// gpuSocketDenied are refused, with EPERM, under a policy that allows the
// GPU's sequenced-packet socket and names no proxy socket. The NVIDIA library
// tries to connect one such socket to its optional process-sharing daemon and
// carries on when that fails, so the worker has no need of connect, and a
// sequenced-packet socket cannot send until it is connected. Refusing it
// closes the way out on every kernel, including those where Landlock cannot
// yet refuse a connection to a pathname socket.
//
// bind and listen cannot be refused the same way: the library binds an
// abstract name ("cuda-uvmfd-...") and listens on it while starting, and
// fails if either is refused (ntbrainbox's live ds4 test, 2026-11-15).
//
// With a proxy socket the worker has to connect, and Landlock decides where.
var gpuSocketDenied = []string{"connect"}

// metadataLeftToMounts stop being refused when the policy sets
// AllowMetadata. They change a file without opening it for writing, which
// Landlock does not mediate; the read-only mounts the stage sets up for such
// a policy do. truncate is not among them: it has its own option.
var metadataLeftToMounts = []string{
	"chmod", "fchmod", "fchmodat", "fchmodat2",
	"chown", "lchown", "fchown", "fchownat",
	"utime", "utimes", "futimesat", "utimensat",
	"setxattr", "lsetxattr", "fsetxattr", "setxattrat",
	"removexattr", "lremovexattr", "fremovexattr", "removexattrat",
}

// chmodModeArg gives, for each call that sets a file's mode, the offset of
// the argument holding it. With AllowMetadata these calls still return EPERM
// if the mode has a bit of modeSetIDBits: a worker has no business making a
// file that runs as its user for whoever executes it.
var chmodModeArg = []struct {
	name string
	arg  uint32
}{
	{"chmod", seccompOffArg1Lo}, {"fchmod", seccompOffArg1Lo},
	{"fchmodat", seccompOffArg2Lo}, {"fchmodat2", seccompOffArg2Lo},
}

// modeSetIDBits are S_ISUID and S_ISGID.
const modeSetIDBits = 0o6000

// signalsLeftToLandlock stop being refused when the policy sets
// AllowSignals, together with the limit on tgkill and tkill. The other ways
// to send a signal (rt_sigqueueinfo, rt_tgsigqueueinfo, pidfd_send_signal)
// stay refused: ordinary programs do not need them.
var signalsLeftToLandlock = []string{"kill"}

// socketServerDenied are refused, with EPERM, under every policy but one
// that grants the GPU. A worker is given connections, by inheriting them or
// through its proxy socket; it has no need to give a socket a name or to
// accept connections of its own. Landlock stops it creating a socket file
// but not binding an abstract name, which a process outside the sandbox
// could then connect to. The GPU is the exception because the NVIDIA library
// does exactly that while starting (see gpuSocketDenied).
var socketServerDenied = []string{"bind", "listen"}

// socketpairTypes are the kinds of Unix socket socketpair(2) may create:
// stream and sequenced-packet, which are connected to each other for good.
// A datagram pair is refused under every policy, because either end can
// still address any datagram socket on the machine by path with sendto(2)
// or connect(2), and before Landlock ABI 9 nothing else would stop that.
// (A raw Unix socket is a datagram socket under another name.)
func socketpairTypes() []uint32 {
	return append(withSocketFlags(sockStream), withSocketFlags(sockSeqpacket)...)
}

// buildSeccompProgram builds the stage filter for goarch. By default
// socket(2) is denied outright and so is every open with O_TRUNC.
func buildSeccompProgram(goarch string, arch, selfPID uint32, opt filterOptions) ([]sockFilter, error) {
	denied, err := deniedSyscalls(goarch)
	if err != nil {
		return nil, err
	}
	const eperm = seccompRetErrno | linuxEPERM
	need := func(name string) (uintptr, error) {
		nr, ok, err := syscallNR(goarch, name)
		if err != nil || !ok {
			return 0, fmt.Errorf("ntconfine: %s syscall number unavailable for %s: %v", name, goarch, err)
		}
		return nr, nil
	}
	nr, err := need("socketpair")
	if err != nil {
		return nil, err
	}
	argBlocks := unixSocketFilter(uint32(nr), eperm, socketpairTypes())
	// A process may change its own resource limits (pid 0, which is how the
	// C library and Go ask) and nobody else's. Landlock does not mediate
	// prlimit64, and the kernel allows it on any process of the same user:
	// lowering another process's CPU limit kills it. Only 0 is let through,
	// not the worker's own process ID: the filter is inherited by every
	// process the worker starts, and one that outlives the worker would hold
	// a number the kernel can give to another process.
	nr, err = need("prlimit64")
	if err != nil {
		return nil, err
	}
	argBlocks = append(argBlocks, argValueFilter(uint32(nr), seccompOffArg0Lo, []uint32{0}, seccompRetAllow, eperm)...)
	ioctls := slices.Clone(deniedIoctls)
	if !opt.signalScope {
		nr, err = need("fcntl")
		if err != nil {
			return nil, err
		}
		argBlocks = append(argBlocks, argValueFilter(uint32(nr), seccompOffArg1Lo, ownerCommands, eperm, seccompRetAllow)...)
		ioctls = append(ioctls, ownerIoctls...)
	}
	var unixTypes []uint32
	if opt.unixStream {
		unixTypes = append(unixTypes, withSocketFlags(sockStream)...)
	}
	if opt.unixSeqpacket {
		unixTypes = append(unixTypes, withSocketFlags(sockSeqpacket)...)
	}
	if len(unixTypes) > 0 {
		nr, err := need("socket")
		if err != nil {
			return nil, err
		}
		denied = slices.DeleteFunc(denied, func(d uintptr) bool { return d == nr })
		argBlocks = append(argBlocks, unixSocketFilter(uint32(nr), eperm, unixTypes)...)
	}
	var more []string
	if !opt.unixSeqpacket {
		more = append(more, socketServerDenied...)
	} else if !opt.unixStream {
		more = append(more, gpuSocketDenied...)
	}
	for _, name := range more {
		nr, err := need(name)
		if err != nil {
			return nil, err
		}
		denied = append(denied, nr)
	}
	f, err := argFilteredSyscalls(goarch)
	if err != nil {
		return nil, err
	}
	if opt.metadata {
		for _, name := range metadataLeftToMounts {
			if nr, ok, err := syscallNR(goarch, name); err != nil {
				return nil, err
			} else if ok {
				denied = slices.DeleteFunc(denied, func(d uintptr) bool { return d == nr })
			}
		}
		// openat2 is refused only because the O_TRUNC check below cannot
		// see inside its argument. With truncation left to Landlock too,
		// there is nothing left for that refusal to protect.
		if opt.truncate {
			nr, err := need("openat2")
			if err != nil {
				return nil, err
			}
			denied = slices.DeleteFunc(denied, func(d uintptr) bool { return d == nr })
		}
		for _, c := range chmodModeArg {
			if nr, ok, err := syscallNR(goarch, c.name); err != nil {
				return nil, err
			} else if ok {
				argBlocks = append(argBlocks, argBitsFilter(uint32(nr), c.arg, modeSetIDBits, eperm)...)
			}
		}
	}
	if opt.signals {
		for _, name := range signalsLeftToLandlock {
			nr, err := need(name)
			if err != nil {
				return nil, err
			}
			denied = slices.DeleteFunc(denied, func(d uintptr) bool { return d == nr })
		}
		// With no number to match, the block that limits these two to the
		// stage's own PID lets every call through.
		f.tgkill, f.tkill = noSyscall, noSyscall
	}
	if opt.truncate {
		if nr, ok, err := syscallNR(goarch, "truncate"); err == nil && ok {
			denied = slices.DeleteFunc(denied, func(d uintptr) bool { return d == nr })
		}
		f.open, f.openat = noSyscall, noSyscall
	} else if nr, ok, err := syscallNR(goarch, "creat"); err != nil {
		return nil, err
	} else if ok {
		// creat(2) is open with O_TRUNC always set, so it is refused
		// wherever such an open is.
		denied = append(denied, nr)
	}
	return compileSeccompProgram(denied, f.clone, f.clone3, f.open, f.openat, f.ioctl, f.tgkill, f.tkill,
		ioctls, argBlocks, arch, selfPID, newestReviewedSyscall, linuxEPERM, linuxENOSYS), nil
}
