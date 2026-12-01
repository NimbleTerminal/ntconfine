// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"flag"
	"fmt"
	"math/bits"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"nimbleterminal.dev/ntconfine/pkg/confine"
)

// SECURITY.md states facts that customers rely on. Every checkable fact lives
// in a generated region rendered here from the values the code enforces.
// TestSecurityDocInSync fails when a region is stale; `task security-doc`
// (go test -run TestSecurityDocInSync -update-security-doc) rewrites them.
//
// The macOS profile region can only be rendered on macOS, so it is checked and
// updated there and left untouched elsewhere. CI runs on both.

const securityDocPath = "SECURITY.md"

var updateSecurityDoc = flag.Bool("update-security-doc", false, "rewrite the generated regions of SECURITY.md")

// securityDocRegions lists every generated region, in any order. A nil
// renderer result means the region cannot be rendered on this platform.
var securityDocRegions = map[string]func() *string{
	"limits":        func() *string { return ptr(renderLimits()) },
	"landlock":      func() *string { return ptr(renderLandlock()) },
	"seccomp":       func() *string { return ptr(renderSeccomp()) },
	"macos-profile": renderMacOSProfile,
}

func ptr(s string) *string { return &s }

func regionMarkers(name string) (begin, end string) {
	return "<!-- BEGIN GENERATED:" + name + " (edit the code, then run `task security-doc`) -->",
		"<!-- END GENERATED:" + name + " -->"
}

var (
	regionMarkerRE = regexp.MustCompile(`<!-- (BEGIN|END) GENERATED:([a-z-]+)[^>]*-->`)
	// Facts that belong in a generated region, never in hand-written prose.
	proseHexRE  = regexp.MustCompile(`\b0x[0-9a-fA-F]+\b`)
	proseSizeRE = regexp.MustCompile(`\b\d+\s*(KiB|MiB|GiB|bytes)\b`)
)

func TestSecurityDocInSync(t *testing.T) {
	raw, err := os.ReadFile(securityDocPath)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)

	for _, m := range regionMarkerRE.FindAllStringSubmatch(doc, -1) {
		if _, known := securityDocRegions[m[2]]; !known {
			t.Errorf("%s has a marker for unknown region %q", securityDocPath, m[2])
		}
	}

	names := make([]string, 0, len(securityDocRegions))
	for name := range securityDocRegions {
		names = append(names, name)
	}
	slices.Sort(names)

	prose := doc
	updated := doc
	stale := false
	for _, name := range names {
		begin, end := regionMarkers(name)
		if strings.Count(doc, begin) != 1 || strings.Count(doc, end) != 1 {
			t.Fatalf("%s must contain exactly one %q ... %q pair", securityDocPath, begin, end)
		}
		bodyOf := func(s string) (pre, body, post string) {
			i := strings.Index(s, begin) + len(begin)
			j := strings.Index(s, end)
			if j < i {
				t.Fatalf("region %q: end marker precedes begin marker", name)
			}
			return s[:i], s[i:j], s[j:]
		}
		pre, _, post := bodyOf(prose)
		prose = pre + post

		want := securityDocRegions[name]()
		if want == nil {
			continue
		}
		pre, got, post := bodyOf(updated)
		wantBody := "\n" + strings.TrimRight(*want, "\n") + "\n"
		if got != wantBody {
			stale = true
			if !*updateSecurityDoc {
				t.Errorf("%s region %q does not match the code; run `task security-doc`.\n--- in file ---%s--- from code ---%s", securityDocPath, name, got, wantBody)
			}
			updated = pre + wantBody + post
		}
	}

	if stale && *updateSecurityDoc {
		if err := os.WriteFile(securityDocPath, []byte(updated), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("rewrote generated regions of %s", securityDocPath)
	}

	for _, re := range []*regexp.Regexp{proseHexRE, proseSizeRE} {
		for _, hit := range re.FindAllString(prose, -1) {
			t.Errorf("%s states %q outside a generated region; move the fact into a region rendered from code", securityDocPath, hit)
		}
	}
}

func formatBytes(n uint64) string {
	for _, u := range []struct {
		size uint64
		name string
	}{{1 << 30, "GiB"}, {1 << 20, "MiB"}, {1 << 10, "KiB"}} {
		if n >= u.size && n%u.size == 0 {
			return fmt.Sprintf("%d %s", n/u.size, u.name)
		}
	}
	return fmt.Sprintf("%d bytes", n)
}

func renderLimits() string {
	var b strings.Builder
	b.WriteString("| Limit | Value | Set by |\n| --- | --- | --- |\n")
	for _, row := range [][3]string{
		{"Paths in each `Policy` list", fmt.Sprint(confine.MaxPolicyPaths), "`confine.MaxPolicyPaths`"},
		{"Total length of all `Policy` paths", formatBytes(confine.MaxPolicyPathBytes), "`confine.MaxPolicyPathBytes`"},
		{"Encoded `StageSpec`", formatBytes(confine.MaxSpecBytes), "`confine.MaxSpecBytes`"},
		{"Captured worker `stderr`", formatBytes(confine.MaxStderrBytes), "`confine.MaxStderrBytes`"},
		{"`Policy.ProxySocket` path", fmt.Sprint(confine.MaxProxySocketPathBytes) + " bytes", "`confine.MaxProxySocketPathBytes`"},
		{"Linux `RLIMIT_NOFILE` default", fmt.Sprint(defaultMaxOpenFiles), "`Policy.MaxOpenFiles`"},
		{"Linux `RLIMIT_AS` default", formatBytes(defaultMaxAddressSpace), "`Policy.MaxAddressSpace`"},
		{"Linux `RLIMIT_NPROC` default", fmt.Sprint(defaultMaxProcesses), "`Policy.MaxProcesses`"},
	} {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", row[0], row[1], row[2])
	}
	return b.String()
}

// bitNames renders the set bits of mask as backquoted kernel constant names.
func bitNames(prefix string, names []string, mask uint64) string {
	var out []string
	for mask != 0 {
		bit := bits.TrailingZeros64(mask)
		mask &^= 1 << bit
		if bit >= len(names) {
			out = append(out, fmt.Sprintf("`unknown bit %d`", bit))
			continue
		}
		out = append(out, "`"+prefix+names[bit]+"`")
	}
	return strings.Join(out, ", ")
}

func renderLandlock() string {
	const fs, net, scope = "LANDLOCK_ACCESS_FS_", "LANDLOCK_ACCESS_NET_", "LANDLOCK_SCOPE_"
	maxABI := len(fsMaskForABI) - 1
	var b strings.Builder
	fmt.Fprintf(&b, "- **Minimum Landlock ABI:** %d (Linux %s). Older kernels are reported as unavailable.\n", minLandlockABI, minLandlockKernel)
	fmt.Fprintf(&b, "- **Highest Landlock ABI requested:** %d. If a newer kernel rejects the request, the stage retries at ABI %d.\n\n", maxABI, fallbackABI)

	b.WriteString("| Granted on | Rights |\n| --- | --- |\n")
	for _, row := range []struct {
		on   string
		mask uint64
	}{
		{"`Policy.ReadPaths`", accessReadPath},
		{"`Policy.WritePaths`", accessWritePath},
		{"`Policy.ExecPaths` and the worker binary", accessExecPath},
		{"`/dev/null`", accessDevNull},
		{"the `Policy.ProxySocket` socket file", accessProxySocket},
	} {
		fmt.Fprintf(&b, "| %s | %s |\n", row.on, bitNames(fs, landlockFSNames, row.mask))
	}
	ticks := func(paths []string) string { return "`" + strings.Join(paths, "`, `") + "`" }
	for _, row := range []struct {
		on   string
		mask uint64
	}{
		{"with `Policy.GPU`, the NVIDIA device nodes present: " + ticks(gpuDevicePatterns), accessGPUDevice},
		{"with `Policy.GPU`: " + ticks(gpuReadPaths), accessReadPath},
		{"with `Policy.GPU`, of the worker's own process: " + ticks(gpuSelfWritePaths), accessGPUSelfWrite},
	} {
		fmt.Fprintf(&b, "| %s | %s |\n", row.on, bitNames(fs, landlockFSNames, row.mask))
	}
	fmt.Fprintf(&b, "\n`Policy.ProxySocket` needs Landlock ABI %d (Linux %s), the first that mediates connecting to a pathname Unix socket. On an older kernel a policy that sets it is refused.\n", resolveUnixMinABI, resolveUnixMinKernel)
	fmt.Fprintf(&b, "\nA path that is a file rather than a directory receives only the rights above that are also in: %s. The proxy socket's right is the exception: it is given to the socket file itself.\n\n", bitNames(fs, landlockFSNames, accessFileMask))

	b.WriteString("Every filesystem right the kernel's ABI supports is handled, so anything not granted above is denied:\n\n")
	b.WriteString("| From ABI | Rights handled |\n| --- | --- |\n")
	var prev uint64
	for abi := 1; abi <= maxABI; abi++ {
		if added := fsMaskForABI[abi] &^ prev; added != 0 {
			fmt.Fprintf(&b, "| %d | %s |\n", abi, bitNames(fs, landlockFSNames, added))
		}
		prev = fsMaskForABI[abi]
	}

	b.WriteString("\nNetwork and IPC rights are handled with no allow rules, so they are denied outright:\n\n")
	b.WriteString("| From ABI | Denied |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| %d | %s |\n", netTCPMinABI, bitNames(net, landlockNetNames, accessNetTCP))
	fmt.Fprintf(&b, "| %d | %s |\n", scopeMinABI, bitNames(scope, landlockScopeNames, scopeAll))
	fmt.Fprintf(&b, "| %d | %s |\n", netUDPMinABI, bitNames(net, landlockNetNames, accessNetAll&^accessNetTCP))
	return b.String()
}

func renderSeccomp() string {
	var b strings.Builder
	arches := make([]string, 0, len(syscallTable))
	for arch := range syscallTable {
		arches = append(arches, arch)
	}
	slices.Sort(arches)
	audit := map[string]uint32{"amd64": auditArchX8664, "arm64": auditArchAArch64}
	var archList []string
	for _, arch := range arches {
		archList = append(archList, fmt.Sprintf("`%s` (`AUDIT_ARCH` `%#x`)", arch, audit[arch]))
	}
	fmt.Fprintf(&b, "- **Architectures:** %s. A syscall from any other architecture, or with a number at or above `%#x` (the x32 ABI), kills the process.\n", strings.Join(archList, ", "), uint32(x32Bit))
	fmt.Fprintf(&b, "- **Syscalls newer than this filter:** every number above `%d`, the newest it was reviewed against, returns `ENOSYS`, as on a kernel that does not have the call. The filter allows what it does not list, so a call that a newer kernel adds is refused until it has been looked at.\n", newestReviewedSyscall)
	b.WriteString("- **`clone3`** returns `ENOSYS`, so `glibc` falls back to `clone`, whose flags can be inspected.\n")
	fmt.Fprintf(&b, "- **`clone`** returns `EPERM` if any namespace flag in `%#x` (`CLONE_NEW*`) or `CLONE_PARENT` (`%#x`) is set; ordinary thread and process creation is allowed. A process made with `CLONE_PARENT` would be a child of the host, which never reaps it.\n", uint32(cloneNewMask), uint32(cloneParent))
	fmt.Fprintf(&b, "- **`open`** and **`openat`** return `EPERM` if `O_TRUNC` (`%#x`) is set, and **`creat`**, which always truncates, returns `EPERM`, unless the policy sets `Policy.AllowTruncate` or `Policy.GPU` (the NVIDIA library opens files of its own process that way). Then they and `truncate` are not filtered, and Landlock's truncate right decides per file.\n", uint32(oTruncMask))
	ioctlName := map[uint32]string{
		ioctlFsSetFlags64: "FS_IOC_SETFLAGS", ioctlFsSetFlags32: "FS_IOC32_SETFLAGS", ioctlFsSetXattr: "FS_IOC_FSSETXATTR", ioctlTiocsti: "TIOCSTI",
		ioctlFioSetown: "FIOSETOWN", ioctlSiocSpgrp: "SIOCSPGRP",
	}
	codes := func(list []uint32) string {
		var out []string
		for _, c := range list {
			name, ok := ioctlName[c]
			if !ok {
				name = "unnamed"
			}
			out = append(out, fmt.Sprintf("`%s` (`%#x`)", name, c))
		}
		return strings.Join(out, ", ")
	}
	fmt.Fprintf(&b, "- **`ioctl`** returns `EPERM` for these request codes: %s.\n", codes(deniedIoctls))
	fmt.Fprintf(&b, "- **`prlimit64`** returns `EPERM` unless its first argument is `0`, which names the calling process. A process may read and change its own resource limits and nobody else's; the kernel would let it change those of any process of the same user, and a CPU limit of one second kills a process. A process ID is refused even when it is the caller's own: a number in the filter would outlive the process it named.\n")
	fcntlName := map[uint32]string{fSetown: "F_SETOWN", fSetownEx: "F_SETOWN_EX"}
	var commands []string
	for _, c := range ownerCommands {
		commands = append(commands, fmt.Sprintf("`%s` (`%d`)", fcntlName[c], c))
	}
	fmt.Fprintf(&b, "- **`fcntl`** with %s, and **`ioctl`** with %s, return `EPERM` where the kernel has no Landlock signal scope (below ABI %d, Linux %s). They choose the process that a descriptor's signals go to, and without the scope that could be any process of the same user, with any signal. From ABI %d the scope keeps those signals inside the sandbox and they are not filtered.\n",
		strings.Join(commands, " or "), codes(ownerIoctls), scopeMinABI, scopeMinKernel, scopeMinABI)
	fmt.Fprintf(&b, "- **`tgkill`** and **`tkill`** return `EPERM` unless their first argument is the worker's own PID, and **`%s`** is denied outright (below), unless the policy sets `Policy.AllowSignals`. Then none of the three is filtered and Landlock's signal scope decides: a signal reaches only a process in the worker's own sandbox. That needs Landlock ABI %d (Linux %s); on an older kernel a policy that sets it is refused.\n", strings.Join(signalsLeftToLandlock, "`**, **`"), scopeMinABI, scopeMinKernel)
	fmt.Fprintf(&b, "- **`socket`** is denied outright (below) unless the policy sets `Policy.ProxySocket`. Then it is allowed only for domain `AF_UNIX` (`%d`) with type `SOCK_STREAM` (`%d`), alone or with `SOCK_NONBLOCK` (`%#x`) and `SOCK_CLOEXEC` (`%#x`); any other domain, type or flag returns `EPERM`.\n",
		afUnix, sockStream, uint32(sockNonblock), uint32(sockCloexec))
	fmt.Fprintf(&b, "- **`socket`** with `Policy.GPU`: also allowed for `AF_UNIX` with type `SOCK_SEQPACKET` (`%d`) and the same two flags. The NVIDIA library creates one such socket while starting and fails if it cannot.\n", sockSeqpacket)
	fmt.Fprintf(&b, "- **`socketpair`** is allowed only for `AF_UNIX` with type `SOCK_STREAM` or `SOCK_SEQPACKET` and the same two flags, under every policy. Anything else returns `EPERM`, datagram pairs included: either end of one could address any datagram socket on the machine by path.\n")
	fmt.Fprintf(&b, "- **`%s`** return `EPERM` under every policy except one that sets `Policy.GPU`, so a worker cannot give a socket a name or start listening on one. The NVIDIA library names a socket of its own and listens on it while starting, and fails if it cannot.\n", strings.Join(socketServerDenied, "`** and **`"))
	fmt.Fprintf(&b, "- **`%s`** with `Policy.GPU` and no `Policy.ProxySocket`: returns `EPERM`, so the socket that policy allows cannot be connected to anything, on any kernel.\n", strings.Join(gpuSocketDenied, "`**, **`"))
	fmt.Fprintf(&b, "- **Filesystem metadata mutation** (the group below) is denied outright unless the policy sets `Policy.AllowMetadata`. Then these are not filtered: `%s`. The stage has first made every mount read-only but the writable paths (section 8), so the kernel refuses them everywhere else. `truncate` is not among them; `openat2` is released as well if the policy also sets `Policy.AllowTruncate`.\n", strings.Join(metadataLeftToMounts, "`, `"))
	var modeCalls []string
	for _, c := range chmodModeArg {
		modeCalls = append(modeCalls, "`"+c.name+"`")
	}
	fmt.Fprintf(&b, "- With `Policy.AllowMetadata`, %s still return `EPERM` for a mode with a set-ID bit (`%#o`, `S_ISUID` and `S_ISGID`).\n", strings.Join(modeCalls, ", "), modeSetIDBits)
	b.WriteString("- **Denied with `EPERM`:**\n")
	for _, g := range deniedGroups {
		calls := make([]string, len(g.Calls))
		for i, c := range g.Calls {
			calls[i] = "`" + c + "`"
		}
		fmt.Fprintf(&b, "  - **%s:** %s.\n", g.Title, strings.Join(calls, ", "))
	}
	for _, arch := range arches {
		var absent []string
		for _, g := range deniedGroups {
			for _, c := range g.Calls {
				if slices.Contains(syscallAbsent[arch], c) {
					absent = append(absent, "`"+c+"`")
				}
			}
		}
		if len(absent) > 0 {
			fmt.Fprintf(&b, "- **Not present on `%s`** (the kernel has no such syscall there): %s.\n", arch, strings.Join(absent, ", "))
		}
	}
	return b.String()
}
