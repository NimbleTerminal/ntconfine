// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"slices"
	"testing"
)

var seccompArches = map[string]uint32{"amd64": auditArchX8664, "arm64": auditArchAArch64}

// TestStageSeccompProgramDeniesEveryListedSyscall runs the real stage filter
// for both architectures through the BPF simulator.
func TestStageSeccompProgramDeniesEveryListedSyscall(t *testing.T) {
	const selfPID = 4242
	for goarch, audit := range seccompArches {
		prog, err := buildSeccompProgram(goarch, audit, selfPID, filterOptions{})
		if err != nil {
			t.Fatalf("%s: %v", goarch, err)
		}
		if len(prog) > 4096 {
			t.Fatalf("%s: program has %d instructions (BPF_MAXINSNS is 4096)", goarch, len(prog))
		}
		for _, g := range deniedGroups {
			for _, name := range g.Calls {
				nr, ok, err := syscallNR(goarch, name)
				if err != nil {
					t.Fatalf("%s: %v", goarch, err)
				}
				if !ok {
					continue
				}
				if got := evalSeccompBPF(t, prog, uint32(nr), audit, 0, 0, 0, 0); got != seccompRetErrno|linuxEPERM {
					t.Errorf("%s: %s (%d) = %#x, want EPERM", goarch, name, nr, got)
				}
			}
		}
		clone3, _, _ := syscallNR(goarch, "clone3")
		if got := evalSeccompBPF(t, prog, uint32(clone3), audit, 0, 0, 0, 0); got != seccompRetErrno|linuxENOSYS {
			t.Errorf("%s: clone3 = %#x, want ENOSYS", goarch, got)
		}
		// read(2) is 0 on amd64 and 63 on arm64; neither may be denied.
		for _, nr := range []uint32{0, 63} {
			denied, _ := deniedSyscalls(goarch)
			if slices.Contains(denied, uintptr(nr)) {
				continue
			}
			if got := evalSeccompBPF(t, prog, nr, audit, 0, 0, 0, 0); got != seccompRetAllow {
				t.Errorf("%s: syscall %d = %#x, want allow", goarch, nr, got)
			}
		}
	}
}

// Socket domains and types, by their Linux numbers.
const (
	testAFInet    = 2
	testAFInet6   = 10
	testAFNetlink = 16
	testAFPacket  = 17
	testAFAlg     = 38
	testAFVsock   = 40
	testSockDgram = 2
	testSockRaw   = 3
	testSockSeq   = 5
)

// Without a proxy socket, no socket of any kind can be created.
func TestDefaultFilterDeniesEverySocket(t *testing.T) {
	for goarch, audit := range seccompArches {
		prog, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{})
		if err != nil {
			t.Fatal(err)
		}
		socketNR, _, _ := syscallNR(goarch, "socket")
		for _, domain := range []uint32{afUnix, testAFInet, testAFInet6, testAFNetlink} {
			for _, typ := range []uint32{sockStream, sockStream | sockCloexec, testSockDgram} {
				if got := evalSeccompBPF(t, prog, uint32(socketNR), audit, domain, 0, typ, 0); got != seccompRetErrno|linuxEPERM {
					t.Errorf("%s: socket(%d, %#x) = %#x, want EPERM", goarch, domain, typ, got)
				}
			}
		}
	}
}

// With a proxy socket, exactly one kind of socket can be created: a Unix
// stream socket. Which address it may connect to is Landlock's decision, not
// this filter's; here the point is that nothing but AF_UNIX SOCK_STREAM
// exists to connect with.
func TestProxySocketFilterAllowsOnlyUnixStreamSockets(t *testing.T) {
	for goarch, audit := range seccompArches {
		prog, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{unixStream: true})
		if err != nil {
			t.Fatal(err)
		}
		nr, _, _ := syscallNR(goarch, "socket")
		socket := func(domain, typ uint32) uint32 {
			return evalSeccompBPF(t, prog, uint32(nr), audit, domain, 0, typ, 0)
		}
		for _, typ := range []uint32{sockStream, sockStream | sockNonblock, sockStream | sockCloexec, sockStream | sockNonblock | sockCloexec} {
			if got := socket(afUnix, typ); got != seccompRetAllow {
				t.Errorf("%s: socket(AF_UNIX, %#x) = %#x, want allow", goarch, typ, got)
			}
		}
		for _, domain := range []uint32{0, testAFInet, testAFInet6, testAFNetlink, testAFPacket, testAFAlg, testAFVsock, 31, 44, 0xffffffff} {
			for _, typ := range []uint32{sockStream, sockStream | sockCloexec, testSockDgram, testSockRaw} {
				if got := socket(domain, typ); got != seccompRetErrno|linuxEPERM {
					t.Errorf("%s: socket(domain %d, %#x) = %#x, want EPERM", goarch, domain, typ, got)
				}
			}
		}
		// A Unix socket of any other type, or with an unknown flag bit, is refused.
		for _, typ := range []uint32{0, testSockDgram, testSockRaw, testSockSeq, testSockDgram | sockCloexec, testSockSeq | sockNonblock,
			sockStream | 0x4000, sockStream | 0x10, sockStream | 0x80000000, 0x801 | 0x1000} {
			if got := socket(afUnix, typ); got != seccompRetErrno|linuxEPERM {
				t.Errorf("%s: socket(AF_UNIX, %#x) = %#x, want EPERM", goarch, typ, got)
			}
		}
	}
}

// Allowing Unix stream sockets must change the verdict for socket(2) and for
// nothing else. Every other syscall, with a spread of arguments that reach
// each argument-inspecting block, gets the same answer from both filters.
func TestProxySocketFilterChangesNothingButSocket(t *testing.T) {
	args := [][4]uint32{
		{0, 0, 0, 0},
		{afUnix, 0, sockStream, 0},
		{cloneNewMask, 0, oTruncMask, oTruncMask},
		{0x40000000, 0, ioctlTiocsti, 0x200},
		{4242, 0, ioctlFsSetFlags64, 0},
		{9999, 0, ioctlFsSetXattr, 0},
		{4242, 1, 0, 0},
		{0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff},
	}
	for goarch, audit := range seccompArches {
		closed, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{})
		if err != nil {
			t.Fatal(err)
		}
		open, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{unixStream: true})
		if err != nil {
			t.Fatal(err)
		}
		socketNR, _, _ := syscallNR(goarch, "socket")
		compared := 0
		for nr := uint32(0); nr < 600; nr++ {
			if nr == uint32(socketNR) {
				continue
			}
			for _, a := range args {
				want := evalSeccompBPF(t, closed, nr, audit, a[0], a[1], a[2], a[3])
				got := evalSeccompBPF(t, open, nr, audit, a[0], a[1], a[2], a[3])
				if got != want {
					t.Fatalf("%s: syscall %d args %v: %#x with a proxy socket, %#x without", goarch, nr, a, got, want)
				}
				compared++
			}
		}
		if compared < 4000 {
			t.Fatalf("only %d cases compared", compared)
		}
		// Spot checks that the comparison above reached blocks that deny:
		// an identical pair of "allow" verdicts would prove nothing.
		for name, c := range map[string]struct {
			call string
			a    [4]uint32
			want uint32
		}{
			"io_uring stays denied":       {"io_uring_setup", args[0], seccompRetErrno | linuxEPERM},
			"openat with O_TRUNC":         {"openat", [4]uint32{0, 0, 0, oTruncMask}, seccompRetErrno | linuxEPERM},
			"clone with a new namespace":  {"clone", [4]uint32{cloneNewMask, 0, 0, 0}, seccompRetErrno | linuxEPERM},
			"ioctl TIOCSTI":               {"ioctl", [4]uint32{0, 0, ioctlTiocsti, 0}, seccompRetErrno | linuxEPERM},
			"tgkill of another process":   {"tgkill", [4]uint32{9999, 0, 0, 0}, seccompRetErrno | linuxEPERM},
			"unshare stays denied":        {"unshare", args[0], seccompRetErrno | linuxEPERM},
			"clone3 still answers ENOSYS": {"clone3", args[0], seccompRetErrno | linuxENOSYS},
			"tgkill of itself":            {"tgkill", [4]uint32{4242, 0, 0, 0}, seccompRetAllow},
		} {
			nr, _, _ := syscallNR(goarch, c.call)
			if got := evalSeccompBPF(t, open, uint32(nr), audit, c.a[0], c.a[1], c.a[2], c.a[3]); got != c.want {
				t.Errorf("%s: %s = %#x, want %#x", goarch, name, got, c.want)
			}
		}
		// A call from another architecture is still killed before anything else.
		other := auditArchX8664
		if audit == auditArchX8664 {
			other = auditArchAArch64
		}
		if got := evalSeccompBPF(t, open, uint32(socketNR), uint32(other), afUnix, 0, sockStream, 0); got != seccompRetKill {
			t.Errorf("%s: socket from a foreign architecture = %#x, want kill", goarch, got)
		}
	}
}

// Allowing truncation changes the verdict for truncate(2) and for open and
// openat with O_TRUNC, and for nothing else.
func TestTruncateFilterChangesOnlyTruncation(t *testing.T) {
	args := [][4]uint32{
		{0, 0, 0, 0},
		{0, 0, oTruncMask, oTruncMask},
		{cloneNewMask, 0, ioctlTiocsti, 0},
		{4242, 0, ioctlFsSetXattr, oTruncMask},
		{9999, 1, afUnix, sockStream},
		{0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff},
	}
	for goarch, audit := range seccompArches {
		closed, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{})
		if err != nil {
			t.Fatal(err)
		}
		open, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{truncate: true})
		if err != nil {
			t.Fatal(err)
		}
		changed := map[uint32]bool{}
		for _, name := range []string{"truncate", "open", "openat", "creat"} {
			if nr, ok, _ := syscallNR(goarch, name); ok {
				changed[uint32(nr)] = true
			}
		}
		// creat always truncates, so it is refused wherever O_TRUNC is.
		if creat, ok, _ := syscallNR(goarch, "creat"); ok {
			if got := evalSeccompBPF(t, closed, uint32(creat), audit, 0, 0o644, 0, 0); got != seccompRetErrno|linuxEPERM {
				t.Errorf("%s: default creat = %#x, want EPERM", goarch, got)
			}
		}
		for nr := uint32(0); nr < 600; nr++ {
			for _, a := range args {
				want := evalSeccompBPF(t, closed, nr, audit, a[0], a[1], a[2], a[3])
				got := evalSeccompBPF(t, open, nr, audit, a[0], a[1], a[2], a[3])
				if changed[nr] {
					if got != seccompRetAllow {
						t.Errorf("%s: syscall %d args %v = %#x with truncation allowed, want allow", goarch, nr, a, got)
					}
				} else if got != want {
					t.Fatalf("%s: syscall %d args %v: %#x with truncation allowed, %#x without", goarch, nr, a, got, want)
				}
			}
		}
		// And the default really does refuse them, so the above is a change.
		openat, _, _ := syscallNR(goarch, "openat")
		trunc, _, _ := syscallNR(goarch, "truncate")
		if got := evalSeccompBPF(t, closed, uint32(openat), audit, 0, 0, 0, oTruncMask); got != seccompRetErrno|linuxEPERM {
			t.Errorf("%s: default openat with O_TRUNC = %#x, want EPERM", goarch, got)
		}
		if got := evalSeccompBPF(t, closed, uint32(trunc), audit, 0, 0, 0, 0); got != seccompRetErrno|linuxEPERM {
			t.Errorf("%s: default truncate = %#x, want EPERM", goarch, got)
		}
		// ftruncate was never filtered and other metadata calls still are.
		for _, name := range []string{"fchmod", "fchown", "setxattr", "io_uring_setup", "unshare"} {
			nr, _, _ := syscallNR(goarch, name)
			if got := evalSeccompBPF(t, open, uint32(nr), audit, 0, 0, 0, 0); got != seccompRetErrno|linuxEPERM {
				t.Errorf("%s: %s = %#x with truncation allowed, want EPERM", goarch, name, got)
			}
		}
	}
}

// A GPU policy lets the worker create one more kind of socket, a Unix
// sequenced-packet socket, and still no stream, datagram or network socket.
func TestGPUFilterAllowsOnlyUnixSeqpacketSockets(t *testing.T) {
	for goarch, audit := range seccompArches {
		prog, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{unixSeqpacket: true})
		if err != nil {
			t.Fatal(err)
		}
		nr, _, _ := syscallNR(goarch, "socket")
		socket := func(domain, typ uint32) uint32 { return evalSeccompBPF(t, prog, uint32(nr), audit, domain, 0, typ, 0) }
		for _, typ := range withSocketFlags(sockSeqpacket) {
			if got := socket(afUnix, typ); got != seccompRetAllow {
				t.Errorf("%s: socket(AF_UNIX, %#x) = %#x, want allow", goarch, typ, got)
			}
		}
		for _, typ := range []uint32{sockStream, sockStream | sockCloexec, testSockDgram, testSockRaw, 0, sockSeqpacket | 0x4000} {
			if got := socket(afUnix, typ); got != seccompRetErrno|linuxEPERM {
				t.Errorf("%s: socket(AF_UNIX, %#x) = %#x, want EPERM", goarch, typ, got)
			}
		}
		for _, domain := range []uint32{testAFInet, testAFInet6, testAFNetlink, testAFPacket, testAFVsock} {
			for _, typ := range []uint32{sockSeqpacket, sockSeqpacket | sockCloexec, sockStream} {
				if got := socket(domain, typ); got != seccompRetErrno|linuxEPERM {
					t.Errorf("%s: socket(domain %d, %#x) = %#x, want EPERM", goarch, domain, typ, got)
				}
			}
		}
		// Both kinds together, as for a GPU worker that also has a proxy socket.
		both, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{unixStream: true, unixSeqpacket: true, truncate: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, typ := range append(withSocketFlags(sockStream), withSocketFlags(sockSeqpacket)...) {
			if got := evalSeccompBPF(t, both, uint32(nr), audit, afUnix, 0, typ, 0); got != seccompRetAllow {
				t.Errorf("%s: combined filter, socket(AF_UNIX, %#x) = %#x, want allow", goarch, typ, got)
			}
		}
		if got := evalSeccompBPF(t, both, uint32(nr), audit, testAFInet, 0, sockStream, 0); got != seccompRetErrno|linuxEPERM {
			t.Errorf("%s: combined filter allows a network socket: %#x", goarch, got)
		}
		// Everything after the socket block still works in the combined filter.
		for name, c := range map[string][2]uint32{"io_uring_setup": {0, seccompRetErrno | linuxEPERM}, "unshare": {0, seccompRetErrno | linuxEPERM}, "clone3": {0, seccompRetErrno | linuxENOSYS}} {
			n, _, _ := syscallNR(goarch, name)
			if got := evalSeccompBPF(t, both, uint32(n), audit, c[0], 0, 0, 0); got != c[1] {
				t.Errorf("%s: combined filter, %s = %#x, want %#x", goarch, name, got, c[1])
			}
		}
		clone, _, _ := syscallNR(goarch, "clone")
		if got := evalSeccompBPF(t, both, uint32(clone), audit, cloneNewMask, 0, 0, 0); got != seccompRetErrno|linuxEPERM {
			t.Errorf("%s: combined filter lets clone make a namespace: %#x", goarch, got)
		}
	}
}

// Who may connect, name a socket and listen, under each kind of policy. Only
// a GPU policy may name a socket and listen, because the NVIDIA library has
// to; only a GPU policy without a proxy socket is refused connect.
func TestFilterSocketUseByPolicy(t *testing.T) {
	const allow, eperm = uint32(seccompRetAllow), uint32(seccompRetErrno | linuxEPERM)
	for goarch, audit := range seccompArches {
		for _, c := range []struct {
			name                  string
			opt                   filterOptions
			connect, bind, listen uint32
		}{
			{"default", filterOptions{}, allow, eperm, eperm},
			{"truncate", filterOptions{truncate: true}, allow, eperm, eperm},
			{"proxy socket", filterOptions{unixStream: true}, allow, eperm, eperm},
			{"gpu", filterOptions{unixSeqpacket: true, truncate: true}, eperm, allow, allow},
			{"gpu and proxy socket", filterOptions{unixStream: true, unixSeqpacket: true, truncate: true}, allow, allow, allow},
		} {
			prog, err := buildSeccompProgram(goarch, audit, 4242, c.opt)
			if err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]uint32{"connect": c.connect, "bind": c.bind, "listen": c.listen} {
				nr, _, _ := syscallNR(goarch, name)
				if got := evalSeccompBPF(t, prog, uint32(nr), audit, 3, 0, 0, 0); got != want {
					t.Errorf("%s, %s policy: %s = %#x, want %#x", goarch, c.name, name, got, want)
				}
			}
		}
	}
}

// socketpair makes connected stream and sequenced-packet pairs and nothing
// else, whatever the policy: no datagram pair, whose ends could address
// other sockets by path, and no other family.
func TestFilterSocketpairAllowsOnlyConnectedUnixPairs(t *testing.T) {
	const allow, eperm = uint32(seccompRetAllow), uint32(seccompRetErrno | linuxEPERM)
	for goarch, audit := range seccompArches {
		for _, opt := range []filterOptions{{}, {unixStream: true}, {unixSeqpacket: true, truncate: true}, {unixStream: true, unixSeqpacket: true}} {
			prog, err := buildSeccompProgram(goarch, audit, 4242, opt)
			if err != nil {
				t.Fatal(err)
			}
			nr, _, _ := syscallNR(goarch, "socketpair")
			pair := func(domain, typ uint32) uint32 { return evalSeccompBPF(t, prog, uint32(nr), audit, domain, 0, typ, 0) }
			for _, typ := range append(withSocketFlags(sockStream), withSocketFlags(sockSeqpacket)...) {
				if got := pair(afUnix, typ); got != allow {
					t.Errorf("%s %+v: socketpair(AF_UNIX, %#x) = %#x, want allow", goarch, opt, typ, got)
				}
			}
			for _, typ := range append(withSocketFlags(testSockDgram), testSockRaw, testSockRaw|sockCloexec, 0, 4, sockStream|0x4000) {
				if got := pair(afUnix, typ); got != eperm {
					t.Errorf("%s %+v: socketpair(AF_UNIX, %#x) = %#x, want EPERM", goarch, opt, typ, got)
				}
			}
			for _, domain := range []uint32{testAFInet, testAFInet6, testAFNetlink, 30 /* AF_TIPC */} {
				if got := pair(domain, sockStream); got != eperm {
					t.Errorf("%s %+v: socketpair(domain %d) = %#x, want EPERM", goarch, opt, domain, got)
				}
			}
		}
	}
}

// AllowSignals changes the verdict for kill, and for tgkill and tkill aimed
// at another process, and for nothing else. The other ways to send a signal
// stay refused.
func TestSignalsFilterChangesOnlyKillTgkillTkill(t *testing.T) {
	const allow, eperm = uint32(seccompRetAllow), uint32(seccompRetErrno | linuxEPERM)
	args := [][4]uint32{{0, 0, 0, 0}, {4242, 0, 0, 0}, {9999, 0, 9, 0}, {afUnix, 0, sockStream, 0}, {cloneNewMask, 0, oTruncMask, oTruncMask}, {0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff}}
	for goarch, audit := range seccompArches {
		closed, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{})
		if err != nil {
			t.Fatal(err)
		}
		open, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{signals: true})
		if err != nil {
			t.Fatal(err)
		}
		changed := map[uint32]bool{}
		for _, name := range []string{"kill", "tgkill", "tkill"} {
			nr, _, _ := syscallNR(goarch, name)
			changed[uint32(nr)] = true
			for _, a := range args {
				if got := evalSeccompBPF(t, open, uint32(nr), audit, a[0], a[1], a[2], a[3]); got != allow {
					t.Errorf("%s: %s%v = %#x with AllowSignals, want allow", goarch, name, a, got)
				}
			}
			if got := evalSeccompBPF(t, closed, uint32(nr), audit, 9999, 0, 9, 0); got != eperm {
				t.Errorf("%s: %s of another process = %#x by default, want EPERM", goarch, name, got)
			}
		}
		for nr := uint32(0); nr < 600; nr++ {
			if changed[nr] {
				continue
			}
			for _, a := range args {
				if want, got := evalSeccompBPF(t, closed, nr, audit, a[0], a[1], a[2], a[3]), evalSeccompBPF(t, open, nr, audit, a[0], a[1], a[2], a[3]); got != want {
					t.Fatalf("%s: syscall %d args %v: %#x with AllowSignals, %#x without", goarch, nr, a, got, want)
				}
			}
		}
		for _, name := range []string{"rt_sigqueueinfo", "rt_tgsigqueueinfo", "pidfd_send_signal", "pidfd_open", "ptrace"} {
			nr, _, _ := syscallNR(goarch, name)
			if got := evalSeccompBPF(t, open, uint32(nr), audit, 9999, 0, 9, 0); got != eperm {
				t.Errorf("%s: %s = %#x with AllowSignals, want EPERM", goarch, name, got)
			}
		}
	}
}

// AllowMetadata stops the filter refusing the calls that change a file's
// mode, times, owner and attributes, except a mode with a set-ID bit, and
// changes nothing else. openat2 is released only together with truncation.
func TestMetadataFilterChangesOnlyMetadataCalls(t *testing.T) {
	const allow, eperm = uint32(seccompRetAllow), uint32(seccompRetErrno | linuxEPERM)
	args := [][4]uint32{{0, 0, 0, 0}, {0, 0, 0o755, 0o755}, {4242, 0, 0, 0}, {afUnix, 0, sockStream, 0}, {cloneNewMask, 0, oTruncMask, oTruncMask}}
	for goarch, audit := range seccompArches {
		closed, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{truncate: true})
		if err != nil {
			t.Fatal(err)
		}
		open, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{truncate: true, metadata: true})
		if err != nil {
			t.Fatal(err)
		}
		changed := map[uint32]bool{}
		for _, name := range append(slices.Clone(metadataLeftToMounts), "openat2") {
			nr, ok, _ := syscallNR(goarch, name)
			if !ok {
				continue
			}
			changed[uint32(nr)] = true
			if got := evalSeccompBPF(t, closed, uint32(nr), audit, 0, 0, 0o644, 0o644); got != eperm {
				t.Errorf("%s: %s = %#x without AllowMetadata, want EPERM", goarch, name, got)
			}
			if got := evalSeccompBPF(t, open, uint32(nr), audit, 0, 0, 0o644, 0o644); got != allow {
				t.Errorf("%s: %s = %#x with AllowMetadata, want allow", goarch, name, got)
			}
		}
		if len(changed) < 12 {
			t.Fatalf("%s: only %d metadata calls checked", goarch, len(changed))
		}
		for nr := uint32(0); nr < 600; nr++ {
			if changed[nr] {
				continue
			}
			for _, a := range args {
				if want, got := evalSeccompBPF(t, closed, nr, audit, a[0], a[1], a[2], a[3]), evalSeccompBPF(t, open, nr, audit, a[0], a[1], a[2], a[3]); got != want {
					t.Fatalf("%s: syscall %d args %v: %#x with AllowMetadata, %#x without", goarch, nr, a, got, want)
				}
			}
		}
		// A mode with a set-ID bit is refused in whichever argument holds it.
		for _, c := range chmodModeArg {
			nr, ok, _ := syscallNR(goarch, c.name)
			if !ok {
				continue
			}
			for _, mode := range []uint32{0o4755, 0o2755, 0o6000} {
				a1, a2 := uint32(0), uint32(0)
				if c.arg == seccompOffArg1Lo {
					a1 = mode
				} else {
					a2 = mode
				}
				if got := evalSeccompBPF(t, open, uint32(nr), audit, 0, 0, a1, a2); got != eperm {
					t.Errorf("%s: %s with mode %#o = %#x, want EPERM", goarch, c.name, mode, got)
				}
			}
			// The sticky bit is not a set-ID bit.
			if got := evalSeccompBPF(t, open, uint32(nr), audit, 0, 0, 0o1777, 0o1777); got != allow {
				t.Errorf("%s: %s with mode 01777 = %#x, want allow", goarch, c.name, got)
			}
		}
		// Without truncation left to Landlock, openat2 stays refused.
		noTrunc, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{metadata: true})
		if err != nil {
			t.Fatal(err)
		}
		nr, _, _ := syscallNR(goarch, "openat2")
		if got := evalSeccompBPF(t, noTrunc, uint32(nr), audit, 0, 0, 0, 0); got != eperm {
			t.Errorf("%s: openat2 = %#x with AllowMetadata alone, want EPERM", goarch, got)
		}
		for _, name := range []string{"mount", "umount2", "mount_setattr", "unshare", "setns", "pivot_root", "open_tree", "move_mount"} {
			nr, _, _ := syscallNR(goarch, name)
			if got := evalSeccompBPF(t, open, uint32(nr), audit, 0, 0, 0, 0); got != eperm {
				t.Errorf("%s: %s = %#x with AllowMetadata, want EPERM", goarch, name, got)
			}
		}
	}
}

// The calls Linux added after fchmodat2 that change a file without opening it:
// setxattrat and removexattrat (6.13), and file_setattr (6.17), the twin of an
// ioctl the filter refuses. Landlock mediates none of them, so the filter
// must refuse them as it refuses their older forms. open_tree_attr (6.15) is
// open_tree with a mount change attached. The numbers are literals from the
// kernel's tables, the same on both architectures.
func TestFilterRefusesTheNewerMetadataCalls(t *testing.T) {
	const allow, eperm = uint32(seccompRetAllow), uint32(seccompRetErrno | linuxEPERM)
	xattrat := map[string]uint32{"setxattrat": 463, "removexattrat": 466}
	always := map[string]uint32{"open_tree_attr": 467, "file_setattr": 469}
	for goarch, audit := range seccompArches {
		for _, c := range []struct {
			name        string
			opt         filterOptions
			wantXattrat uint32
		}{
			{"default", filterOptions{}, eperm},
			{"truncate", filterOptions{truncate: true}, eperm},
			{"proxy socket", filterOptions{unixStream: true}, eperm},
			{"gpu", filterOptions{unixSeqpacket: true, truncate: true}, eperm},
			{"signals", filterOptions{signals: true}, eperm},
			// With AllowMetadata the read-only mounts decide, as for setxattr.
			{"metadata", filterOptions{metadata: true}, allow},
		} {
			prog, err := buildSeccompProgram(goarch, audit, 4242, c.opt)
			if err != nil {
				t.Fatal(err)
			}
			for name, nr := range xattrat {
				if got := evalSeccompBPF(t, prog, nr, audit, 0, 0, 0, 0); got != c.wantXattrat {
					t.Errorf("%s, %s policy: %s (%d) = %#x, want %#x", goarch, c.name, name, nr, got, c.wantXattrat)
				}
			}
			for name, nr := range always {
				if got := evalSeccompBPF(t, prog, nr, audit, 0, 0, 0, 0); got != eperm {
					t.Errorf("%s, %s policy: %s (%d) = %#x, want EPERM", goarch, c.name, name, nr, got)
				}
			}
		}
	}
}

// Every policy, for the cases below.
var everyFilterOption = []filterOptions{
	{}, {truncate: true}, {unixStream: true}, {unixSeqpacket: true, truncate: true},
	{signals: true, signalScope: true}, {metadata: true}, {metadata: true, truncate: true}, {signalScope: true},
	{unixStream: true, unixSeqpacket: true, truncate: true, signals: true, metadata: true, signalScope: true},
}

// A syscall newer than the table returns ENOSYS under every policy, as on a
// kernel that lacks it: the filter allows what it does not list, so it must
// not allow what it has never seen. Every number the table names, and the
// newest reviewed one, are still decided as before.
func TestFilterRefusesSyscallsNewerThanTheTable(t *testing.T) {
	const enosys = uint32(seccompRetErrno | linuxENOSYS)
	for goarch, audit := range seccompArches {
		for _, opt := range everyFilterOption {
			prog, err := buildSeccompProgram(goarch, audit, 4242, opt)
			if err != nil {
				t.Fatal(err)
			}
			for _, nr := range []uint32{newestReviewedSyscall + 1, newestReviewedSyscall + 2, 512, 600, 1000, x32Bit - 1} {
				if got := evalSeccompBPF(t, prog, nr, audit, 0, 0, 0, 0); got != enosys {
					t.Errorf("%s %+v: syscall %d = %#x, want ENOSYS", goarch, opt, nr, got)
				}
			}
			if got := evalSeccompBPF(t, prog, newestReviewedSyscall, audit, 0, 0, 0, 0); got != seccompRetAllow {
				t.Errorf("%s %+v: syscall %d (the newest reviewed) = %#x, want allow", goarch, opt, newestReviewedSyscall, got)
			}
			// The x32 ABI is still killed, not answered.
			if got := evalSeccompBPF(t, prog, x32Bit|newestReviewedSyscall, audit, 0, 0, 0, 0); got != seccompRetKill {
				t.Errorf("%s %+v: x32 syscall = %#x, want kill", goarch, opt, got)
			}
		}
	}
}

// A worker may read and change its own resource limits, by pid 0 (as the C
// library and Go ask), and nobody else's: the kernel lets any process of the
// same user change another's, and a CPU limit of one second kills it. Its
// own process ID is not let through: a process the worker starts inherits
// the filter, and once the worker has gone that number can be another
// process's.
func TestFilterKeepsResourceLimitsToTheWorker(t *testing.T) {
	const allow, eperm = uint32(seccompRetAllow), uint32(seccompRetErrno | linuxEPERM)
	for goarch, audit := range seccompArches {
		for _, opt := range everyFilterOption {
			prog, err := buildSeccompProgram(goarch, audit, 4242, opt)
			if err != nil {
				t.Fatal(err)
			}
			nr, _, _ := syscallNR(goarch, "prlimit64")
			for pid, want := range map[uint32]uint32{0: allow, 4242: eperm, 1: eperm, 4241: eperm, 9999: eperm, 0xffffffff: eperm} {
				if got := evalSeccompBPF(t, prog, uint32(nr), audit, pid, 0, 0, 0); got != want {
					t.Errorf("%s %+v: prlimit64(pid %d) = %#x, want %#x", goarch, opt, pid, got, want)
				}
			}
		}
	}
}

// clone with CLONE_PARENT is refused under every policy: the new process
// would be a child of the host, which never reaps it. Threads and ordinary
// processes are still made.
func TestFilterRefusesCloneParent(t *testing.T) {
	const allow, eperm = uint32(seccompRetAllow), uint32(seccompRetErrno | linuxEPERM)
	const sigchld, pthreadFlags = 17, 0x3d0f00 // what glibc's pthread_create passes
	for goarch, audit := range seccompArches {
		for _, opt := range everyFilterOption {
			prog, err := buildSeccompProgram(goarch, audit, 4242, opt)
			if err != nil {
				t.Fatal(err)
			}
			nr, _, _ := syscallNR(goarch, "clone")
			for flags, want := range map[uint32]uint32{sigchld: allow, pthreadFlags: allow, cloneParent | sigchld: eperm, cloneParent | pthreadFlags: eperm} {
				if got := evalSeccompBPF(t, prog, uint32(nr), audit, flags, 0, 0, 0); got != want {
					t.Errorf("%s %+v: clone(%#x) = %#x, want %#x", goarch, opt, flags, got, want)
				}
			}
		}
	}
}

// Where Landlock has no signal scope, a worker could make a descriptor send
// any signal to any process of its user (F_SETOWN, then O_ASYNC), so setting
// a descriptor's owner is refused; with the scope the kernel keeps those
// signals in the sandbox and the filter leaves the calls alone. Nothing else
// about the filter changes.
func TestFilterRefusesDescriptorOwnersWithoutSignalScope(t *testing.T) {
	const allow, eperm = uint32(seccompRetAllow), uint32(seccompRetErrno | linuxEPERM)
	const fGetown, fSetfl, fSetsig = 9, 4, 10
	args := [][4]uint32{{0, 0, 0, 0}, {3, 0, fSetown, 0}, {3, 0, fSetownEx, 0}, {3, 0, ioctlFioSetown, 0}, {4242, 0, oTruncMask, oTruncMask}, {0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff}}
	for goarch, audit := range seccompArches {
		unscoped, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{})
		if err != nil {
			t.Fatal(err)
		}
		scoped, err := buildSeccompProgram(goarch, audit, 4242, filterOptions{signalScope: true})
		if err != nil {
			t.Fatal(err)
		}
		fcntl, _, _ := syscallNR(goarch, "fcntl")
		ioctl, _, _ := syscallNR(goarch, "ioctl")
		for _, c := range []struct {
			nr, request    uint32
			unscopedResult uint32
		}{
			{uint32(fcntl), fSetown, eperm}, {uint32(fcntl), fSetownEx, eperm},
			{uint32(fcntl), fGetown, allow}, {uint32(fcntl), fSetfl, allow}, {uint32(fcntl), fSetsig, allow},
			{uint32(ioctl), ioctlFioSetown, eperm}, {uint32(ioctl), ioctlSiocSpgrp, eperm},
		} {
			if got := evalSeccompBPF(t, unscoped, c.nr, audit, 3, 0, c.request, 0); got != c.unscopedResult {
				t.Errorf("%s: syscall %d request %#x = %#x without a signal scope, want %#x", goarch, c.nr, c.request, got, c.unscopedResult)
			}
			if got := evalSeccompBPF(t, scoped, c.nr, audit, 3, 0, c.request, 0); got != allow {
				t.Errorf("%s: syscall %d request %#x = %#x with a signal scope, want allow", goarch, c.nr, c.request, got)
			}
		}
		// The ioctls refused under every policy stay refused either way.
		for _, code := range deniedIoctls {
			if got := evalSeccompBPF(t, scoped, uint32(ioctl), audit, 3, 0, code, 0); got != eperm {
				t.Errorf("%s: ioctl %#x = %#x with a signal scope, want EPERM", goarch, code, got)
			}
		}
		for nr := uint32(0); nr < 600; nr++ {
			if nr == uint32(fcntl) || nr == uint32(ioctl) {
				continue
			}
			for _, a := range args {
				if want, got := evalSeccompBPF(t, unscoped, nr, audit, a[0], a[1], a[2], a[3]), evalSeccompBPF(t, scoped, nr, audit, a[0], a[1], a[2], a[3]); got != want {
					t.Fatalf("%s: syscall %d args %v: %#x with a signal scope, %#x without", goarch, nr, a, got, want)
				}
			}
		}
	}
}

func TestDeniedGroupsAreWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, g := range deniedGroups {
		if g.Title == "" || len(g.Calls) == 0 {
			t.Errorf("empty denied group %+v", g)
		}
		for _, name := range g.Calls {
			if seen[name] {
				t.Errorf("syscall %q is listed twice", name)
			}
			seen[name] = true
			if name == "clone3" || name == "execve" {
				t.Errorf("%s must not be denied with EPERM", name)
			}
		}
	}
	for goarch, table := range syscallTable {
		byNR := map[uintptr]string{}
		for name, nr := range table {
			if other, dup := byNR[nr]; dup {
				t.Errorf("%s: %s and %s share number %d", goarch, name, other, nr)
			}
			byNR[nr] = name
			if nr > newestReviewedSyscall {
				t.Errorf("%s: %s (%d) is above newestReviewedSyscall (%d), so the filter answers it ENOSYS before reaching its rule", goarch, name, nr, newestReviewedSyscall)
			}
			if slices.Contains(syscallAbsent[goarch], name) {
				t.Errorf("%s: %s is both numbered and marked absent", goarch, name)
			}
		}
		if _, _, err := syscallNR(goarch, "no_such_call"); err == nil {
			t.Errorf("%s: unknown syscall name must be an error", goarch)
		}
	}
	if _, err := deniedSyscalls("riscv64"); err == nil {
		t.Error("an architecture without a table must be an error")
	}
}
