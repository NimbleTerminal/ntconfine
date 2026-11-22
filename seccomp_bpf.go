// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

// Classic BPF and seccomp constants from linux/filter.h and linux/seccomp.h.
const (
	bpfLD   = 0x00
	bpfW    = 0x00
	bpfABS  = 0x20
	bpfJMP  = 0x05
	bpfJEQ  = 0x10
	bpfJGE  = 0x30
	bpfJSET = 0x40
	bpfK    = 0x00
	bpfRET  = 0x06

	seccompSetModeFilter = 1
	seccompFilterTSync   = 1
	seccompRetAllow      = 0x7fff0000
	seccompRetErrno      = 0x00050000
	seccompRetKill       = 0x80000000

	// Offsets in struct seccomp_data (little-endian amd64/arm64).
	seccompOffNr     = 0
	seccompOffArch   = 4
	seccompOffArg0Lo = 16
	seccompOffArg0Hi = 20
	seccompOffArg1Lo = 24
	seccompOffArg2Lo = 32

	// CLONE_NEWNS|CLONE_NEWCGROUP|CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNET|CLONE_NEWTIME
	cloneNewMask = 0x7e020080
	// CLONE_PARENT makes the new process a child of the caller's parent,
	// which for a worker is the host: the host never reaps it.
	cloneParent = 0x8000

	// fcntl(2) commands that set the process a descriptor's signals go to.
	fSetown   = 8  // F_SETOWN
	fSetownEx = 15 // F_SETOWN_EX
	// ioctl(2) request codes that do the same on a socket.
	ioctlFioSetown = 0x8901 // FIOSETOWN
	ioctlSiocSpgrp = 0x8902 // SIOCSPGRP

	// O_TRUNC (01000 octal = 0x200 on both x86_64 and arm64 Linux).
	oTruncMask = 0x200

	// ioctl(2) request codes that mutate inode flags or inject terminal input
	// on an O_RDONLY descriptor, which Landlock does not mediate on regular files.
	ioctlFsSetFlags64 = 0x40086602 // _IOW('f', 2, long)
	ioctlFsSetFlags32 = 0x40046602 // _IOW('f', 2, int)
	ioctlFsSetXattr   = 0x401c5820 // _IOW('X', 32, struct fsxattr)
	ioctlTiocsti      = 0x00005412 // TIOCSTI

	x32Bit = 0x40000000

	// socket(2) arguments accepted when a proxy socket is allowed: domain
	// AF_UNIX and type SOCK_STREAM, alone or with the two creation flags.
	afUnix        = 1
	sockStream    = 1
	sockSeqpacket = 5
	sockNonblock  = 0x800   // SOCK_NONBLOCK on x86_64 and arm64
	sockCloexec   = 0x80000 // SOCK_CLOEXEC on x86_64 and arm64

	auditArchX8664   = 0xc000003e
	auditArchAArch64 = 0xc00000b7
)

type sockFilter struct {
	Code uint16
	JT   uint8
	JF   uint8
	K    uint32
}

// unixSocketFilter is the block that decides socket(2), in place of its flat
// denial, when a policy needs Unix sockets, and that always decides
// socketpair(2). It permits exactly
// socket(AF_UNIX, <one of types>, any) and answers every other domain or
// type with EPERM: no TCP, UDP, raw, netlink, packet or vsock socket can be
// created. Which Unix socket may then be connected to is Landlock's job;
// this filter cannot see a socket address.
func unixSocketFilter(socketNR, eperm uint32, types []uint32) []sockFilter {
	n := len(types)
	prog := []sockFilter{
		{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: uint8(n + 5), K: socketNR}, // not socket(2): skip the block
		{Code: bpfLD | bpfW | bpfABS, K: seccompOffArg0Lo},                   // domain
		{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: uint8(n + 1), K: afUnix},
		{Code: bpfLD | bpfW | bpfABS, K: seccompOffArg1Lo}, // type and flags
	}
	for i, typ := range types {
		prog = append(prog, sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: uint8(n - i), JF: 0, K: typ})
	}
	return append(prog,
		sockFilter{Code: bpfRET | bpfK, K: eperm},
		sockFilter{Code: bpfRET | bpfK, K: seccompRetAllow},
	)
}

// argBitsFilter is a block that answers the call nr with errno if the
// argument at offset arg has any bit of mask set, and allows it otherwise.
func argBitsFilter(nr, arg, mask, errno uint32) []sockFilter {
	return []sockFilter{
		{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: 4, K: nr},
		{Code: bpfLD | bpfW | bpfABS, K: arg},
		{Code: bpfJMP | bpfJSET | bpfK, JT: 0, JF: 1, K: mask},
		{Code: bpfRET | bpfK, K: errno},
		{Code: bpfRET | bpfK, K: seccompRetAllow},
	}
}

// argValueFilter is a block that answers the call nr with match if the
// argument at offset arg equals one of values, and with other otherwise.
// values must not be empty.
func argValueFilter(nr, arg uint32, values []uint32, match, other uint32) []sockFilter {
	n := len(values)
	prog := []sockFilter{
		{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: uint8(n + 3), K: nr}, // not this call: skip the block
		{Code: bpfLD | bpfW | bpfABS, K: arg},
	}
	for i, v := range values {
		var jf uint8 // on to the next value; after the last one, to other
		if i == n-1 {
			jf = 1
		}
		prog = append(prog, sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: uint8(n - 1 - i), JF: jf, K: v})
	}
	return append(prog,
		sockFilter{Code: bpfRET | bpfK, K: match},
		sockFilter{Code: bpfRET | bpfK, K: other},
	)
}

// withSocketFlags returns a socket type alone and with each combination of
// the two creation flags.
func withSocketFlags(typ uint32) []uint32 {
	return []uint32{typ, typ | sockNonblock, typ | sockCloexec, typ | sockNonblock | sockCloexec}
}

// compileSeccompProgram builds the stage filter. argBlocks are blocks that
// decide a call by its arguments (unixSocketFilter, argValueFilter,
// argBitsFilter); a call decided there must not also be in calls. ioctlCodes
// are the ioctl(2) request codes refused. A syscall numbered above newestNR,
// one this filter was not written against, returns ENOSYS.
func compileSeccompProgram(calls []uintptr, cloneNR, clone3NR, openNR, openatNR, ioctlNR, tgkillNR, tkillNR uint32, ioctlCodes []uint32, argBlocks []sockFilter, arch, selfPID, newestNR, epermErrno, enosysErrno uint32) []sockFilter {
	eperm := seccompRetErrno | (epermErrno & 0xffff)
	enosys := seccompRetErrno | (enosysErrno & 0xffff)
	prog := []sockFilter{
		{Code: bpfLD | bpfW | bpfABS, K: seccompOffArch}, // seccomp_data.arch
		{Code: bpfJMP | bpfJEQ | bpfK, JT: 1, K: arch},
		{Code: bpfRET | bpfK, K: seccompRetKill},
		{Code: bpfLD | bpfW | bpfABS, K: seccompOffNr},   // seccomp_data.nr
		{Code: bpfJMP | bpfJGE | bpfK, JF: 1, K: x32Bit}, // x32 numbers would bypass checks below
		{Code: bpfRET | bpfK, K: seccompRetKill},
		// The filter allows what it does not list, so a call a newer kernel
		// adds would be allowed unseen. It is refused instead, as a kernel
		// without it would refuse it, until it has been looked at.
		{Code: bpfJMP | bpfJGE | bpfK, JF: 1, K: newestNR + 1},
		{Code: bpfRET | bpfK, K: enosys},
	}
	// Return ENOSYS for clone3(2) so glibc >= 2.34 pthread_create falls back to
	// legacy clone(2), where CLONE_NEW* namespace flags are inspected below.
	prog = append(prog,
		sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JF: 1, K: clone3NR},
		sockFilter{Code: bpfRET | bpfK, K: enosys},
	)
	for _, nr := range calls {
		prog = append(prog,
			sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JF: 1, K: uint32(nr)},
			sockFilter{Code: bpfRET | bpfK, K: eperm},
		)
	}
	prog = append(prog, argBlocks...)
	// Block open(2) and openat(2) with O_TRUNC. Landlock ABI >= 3 (the minimum
	// accepted) already enforces LANDLOCK_ACCESS_FS_TRUNCATE; this is kept as a
	// second layer so open(path, O_RDONLY|O_TRUNC) never truncates a readable file.
	if openNR != noSyscall {
		prog = append(prog,
			sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: 4, K: openNR},
			sockFilter{Code: bpfLD | bpfW | bpfABS, K: seccompOffArg1Lo},
			sockFilter{Code: bpfJMP | bpfJSET | bpfK, JT: 0, JF: 1, K: oTruncMask},
			sockFilter{Code: bpfRET | bpfK, K: eperm},
			sockFilter{Code: bpfRET | bpfK, K: seccompRetAllow},
		)
	}
	// openatNR is noSyscall, like openNR, when the policy lets the worker
	// truncate what it may write. Landlock's truncate right then decides
	// alone, per file.
	if openatNR != noSyscall {
		prog = append(prog,
			sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: 4, K: openatNR},
			sockFilter{Code: bpfLD | bpfW | bpfABS, K: seccompOffArg2Lo},
			sockFilter{Code: bpfJMP | bpfJSET | bpfK, JT: 0, JF: 1, K: oTruncMask},
			sockFilter{Code: bpfRET | bpfK, K: eperm},
			sockFilter{Code: bpfRET | bpfK, K: seccompRetAllow},
		)
	}
	// Block the ioctl(2) request codes in ioctlCodes (those that mutate inode
	// flags or inject terminal input on an O_RDONLY descriptor, which Landlock
	// does not mediate), while permitting normal fd ioctls (FIONBIO).
	prog = append(prog, argValueFilter(ioctlNR, seccompOffArg1Lo, ioctlCodes, eperm, seccompRetAllow)...)
	// Block clone(2) with any CLONE_NEW* namespace creation flag, or with
	// CLONE_PARENT, in arg0.
	prog = append(prog,
		sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: 4, K: cloneNR},
		sockFilter{Code: bpfLD | bpfW | bpfABS, K: seccompOffArg0Lo},
		sockFilter{Code: bpfJMP | bpfJSET | bpfK, JT: 0, JF: 1, K: cloneNewMask | cloneParent},
		sockFilter{Code: bpfRET | bpfK, K: eperm},
		sockFilter{Code: bpfRET | bpfK, K: seccompRetAllow},
	)
	// Restrict tgkill(2) and tkill(2) so the worker can only signal its own PID
	// (closing cross-process signal delivery on kernels < 6.12 without Landlock ABI 6).
	prog = append(prog,
		sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 1, JF: 0, K: tgkillNR},
		sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: 5, K: tkillNR},
		sockFilter{Code: bpfLD | bpfW | bpfABS, K: seccompOffArg0Hi},
		sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 0, JF: 2, K: 0},
		sockFilter{Code: bpfLD | bpfW | bpfABS, K: seccompOffArg0Lo},
		sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 1, JF: 0, K: selfPID},
		sockFilter{Code: bpfRET | bpfK, K: eperm},
		sockFilter{Code: bpfRET | bpfK, K: seccompRetAllow},
	)
	return prog
}
