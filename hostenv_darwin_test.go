// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"bytes"
	"fmt"
	"strconv"
	"syscall"
	"testing"
	"unsafe"
)

// procArgs returns what kern.procargs2 shows of pid, and how many strings
// follow the executable's path and its arguments: the environment, then the
// kernel's own. The count is a lower bound once the arguments are hidden.
func procArgs(pid int) (raw []byte, rest int, err error) {
	mib := []int32{1 /* CTL_KERN */, 49 /* KERN_PROCARGS2 */, int32(pid)}
	buf := make([]byte, 1<<20)
	n := uintptr(len(buf))
	if _, _, e := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, 0); e != 0 {
		return nil, 0, e
	}
	if n < 4 {
		return nil, 0, fmt.Errorf("kern.procargs2 returned %d bytes", n)
	}
	argc := int(*(*int32)(unsafe.Pointer(&buf[0])))
	strs := 0
	for s := range bytes.SplitSeq(buf[4:n], []byte{0}) {
		if len(s) > 0 {
			strs++
		}
	}
	return buf[:n], max(0, strs-(argc+1)), nil
}

func hostEnvReader(targets map[string]int, argvMarker, secret string) {
	conn := WorkerConn()
	defer func() { _ = conn.Close() }()
	for name, pid := range targets {
		raw, rest, err := procArgs(pid)
		if err != nil {
			_, _ = fmt.Fprintf(conn, "%s_err=%v\n", name, err)
			continue
		}
		_, _ = fmt.Fprintf(conn, "%s_argv=%v\n", name, bytes.Contains(raw, []byte(argvMarker)))
		_, _ = fmt.Fprintf(conn, "%s_rest=%d\n", name, rest)
		_, _ = fmt.Fprintf(conn, "%s_secret=%v\n", name, bytes.Contains(raw, []byte(hostEnvSecretName+"="+secret)))
	}
	_, _ = fmt.Fprintln(conn, "done")
}

// A process that links ntconfine marks itself restricted as it starts, and a
// confined worker then reads its command line but not its environment, for
// the victim started with a secret and for the worker's own host. With SIP
// off the kernel shows the environment anyway, and Probe says so.
func TestDarwinWorkerCannotReadTheEnvironmentOfAnNtconfineProcess(t *testing.T) {
	requireSandbox(t)
	m := newHostEnvMarkers()
	pid := startHostEnvVictim(t, m, false)
	var flags uint32
	if _, _, e := syscall.Syscall6(syscall.SYS_CSOPS, uintptr(pid), csOpsStatus, uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags), 0, 0); e != 0 {
		t.Fatalf("csops status of the victim: %v", e)
	}
	if flags&csRestrict == 0 {
		t.Fatalf("the victim, which links ntconfine, is not marked restricted (flags %#x)", flags)
	}
	hidden := Probe().HostEnvironmentHidden
	got := readHostEnv(t, DefaultPolicy(mustExecutable(t)), m, map[string]int{"victim": pid})
	want := map[string]string{
		"victim_argv":   "true",
		"victim_secret": strconv.FormatBool(!hidden),
	}
	if hidden {
		want["victim_rest"], want["host_rest"] = "0", "0"
	}
	for name, v := range want {
		if got[name] != v {
			t.Errorf("%s = %q, want %q (HostEnvironmentHidden %v; all: %v)", name, got[name], v, hidden, got)
		}
	}
}
