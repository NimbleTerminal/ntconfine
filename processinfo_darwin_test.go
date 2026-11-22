// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const processInfoMarker = "nt-helper-processinfo"

func init() {
	if len(os.Args) >= 2 && os.Args[1] == processInfoMarker {
		processInfoWorker()
		os.Exit(0)
	}
}

const (
	darwinSysSysctl   = 202
	darwinSysProcInfo = 336
)

// processInfoWorker runs inside the confined worker and reports, for each
// query, "ok" or the error.
func processInfoWorker() {
	conn := WorkerConn()
	defer func() { _ = conn.Close() }()
	report := func(name string, errno syscall.Errno) {
		v := "ok"
		if errno != 0 {
			v = errno.Error()
		}
		_, _ = fmt.Fprintf(conn, "%s=%s\n", name, v)
	}
	sysctlSize := func(mib ...int32) syscall.Errno {
		var n uintptr
		_, _, e := syscall.Syscall6(darwinSysSysctl, uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)), 0, uintptr(unsafe.Pointer(&n)), 0, 0)
		return e
	}
	report("kern_proc_all", sysctlSize(1 /* CTL_KERN */, 14 /* KERN_PROC */, 0 /* KERN_PROC_ALL */))
	var pids [1024]int32
	_, _, e := syscall.Syscall6(darwinSysProcInfo, 1 /* LISTPIDS */, 1 /* PROC_ALL_PIDS */, 0, 0, uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)*4))
	report("proc_listpids", e)
	var info [512]byte
	pidinfo := func(pid int) syscall.Errno {
		_, _, e := syscall.Syscall6(darwinSysProcInfo, 2 /* PIDINFO */, uintptr(pid), 3 /* PROC_PIDTBSDINFO */, 0, uintptr(unsafe.Pointer(&info[0])), uintptr(len(info)))
		return e
	}
	report("pidinfo_host", pidinfo(os.Getppid()))
	report("pidinfo_self", pidinfo(os.Getpid()))
	_, _ = fmt.Fprintln(conn, "done")
}

// A macOS worker cannot list the machine's processes or read another
// process's information, and can still read its own. (Its host's command
// line remains readable through kern.procargs2, which the profile cannot
// refuse, and its environment is withheld from it: SECURITY.md section 4,
// TestDarwinWorkerCannotReadTheEnvironmentOfAnNtconfineProcess.)
func TestDarwinWorkerCannotListOrInspectOtherProcesses(t *testing.T) {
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
	h, err := StartHelper(HelperConfig{Policy: DefaultPolicy(exe), WorkerPath: exe, WorkerArgs: []string{processInfoMarker}})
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
	for name, want := range map[string]string{
		"kern_proc_all": refused, "proc_listpids": refused, "pidinfo_host": refused, "pidinfo_self": "ok",
	} {
		if got[name] != want {
			t.Errorf("%s = %q, want %q (all: %v)", name, got[name], want, got)
		}
	}
}
