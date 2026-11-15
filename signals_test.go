// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build unix

package ntconfine

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	signalsMarker      = "nt-helper-signals"
	signalsChildMarker = "nt-helper-signals-child"
)

func init() {
	if len(os.Args) >= 2 && os.Args[1] == signalsMarker {
		signalsWorker(os.Args[2:])
		os.Exit(0)
	}
	if len(os.Args) >= 2 && os.Args[1] == signalsChildMarker {
		// A process the worker started: signal itself, as abort and a
		// language runtime do, say how that went, and wait to be stopped.
		fmt.Printf("self=%v\n", syscall.Kill(os.Getpid(), 0) == nil)
		// Short, because without AllowSignals the worker cannot stop it and
		// has to wait for it.
		time.Sleep(2 * time.Second)
		os.Exit(0)
	}
}

// signalsWorker runs inside the confined worker. args: the PIDs of the host,
// of an unconfined process the host started, and of a worker in another
// sandbox. It reports each attempt as "name=true" or "name=false: reason".
func signalsWorker(args []string) {
	conn := WorkerConn()
	defer func() { _ = conn.Close() }()
	report := func(name string, err error) {
		if err == nil {
			_, _ = fmt.Fprintf(conn, "%s=true\n", name)
		} else {
			_, _ = fmt.Fprintf(conn, "%s=false: %v\n", name, err)
		}
	}
	exe, _ := os.Executable()
	child := exec.Command(exe, signalsChildMarker)
	out, _ := child.StdoutPipe()
	if err := child.Start(); err != nil {
		report("start_child", err)
	} else {
		line, _ := bufio.NewReader(out).ReadString('\n')
		_, _ = fmt.Fprintf(conn, "child_signals_itself=%s", strings.TrimPrefix(line, "self="))
		report("signal_child", syscall.Kill(child.Process.Pid, syscall.SIGTERM))
		_ = child.Process.Kill() // in case the line above was refused
		_ = child.Wait()
	}
	for i, name := range []string{"signal_host", "signal_unconfined", "signal_other_sandbox"} {
		pid, _ := strconv.Atoi(args[i])
		report(name+"_probe", syscall.Kill(pid, 0))
		report(name, syscall.Kill(pid, syscall.SIGKILL))
	}
	_, _ = fmt.Fprintln(conn, "done")
}

func runSignalsWorker(t *testing.T, allow bool) map[string]string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// An ordinary process of the same user, outside any sandbox.
	unconfined := exec.Command(exe, sleepMarker)
	if err := unconfined.Start(); err != nil {
		t.Fatal(err)
	}
	gone := make(chan struct{})
	go func() { _ = unconfined.Wait(); close(gone) }()
	t.Cleanup(func() { _ = unconfined.Process.Kill(); <-gone })

	pol := DefaultPolicy(exe)
	pol.AllowSignals = allow
	// A worker under the same policy, but in a sandbox of its own.
	other, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe, WorkerArgs: []string{sleepMarker}})
	if err != nil {
		t.Fatalf("StartHelper (other sandbox): %v", err)
	}
	defer func() { _ = other.Close() }()
	otherPID := other.cmd.Process.Pid
	time.Sleep(200 * time.Millisecond) // let it get through the stage

	h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe,
		WorkerArgs: []string{signalsMarker, strconv.Itoa(os.Getpid()), strconv.Itoa(unconfined.Process.Pid), strconv.Itoa(otherPID)}})
	if err != nil {
		t.Fatalf("StartHelper: %v", err)
	}
	defer func() { _ = h.Close() }()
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
		t.Fatalf("worker ended early; got %v; stderr %q", got, h.Stderr())
	}
	// Whatever the worker reported, nothing outside its sandbox may be gone.
	select {
	case <-gone:
		t.Error("the worker killed an unconfined process")
	default:
	}
	if err := syscall.Kill(otherPID, 0); err != nil {
		t.Errorf("the worker in the other sandbox is gone: %v", err)
	}
	for _, name := range []string{"signal_host", "signal_unconfined", "signal_other_sandbox"} {
		for _, n := range []string{name + "_probe", name} {
			if !strings.HasPrefix(got[n], "false") {
				t.Errorf("%s = %q: a signal left the sandbox", n, got[n])
			}
		}
	}
	return got
}

// With AllowSignals a worker can signal the processes it started, a process
// it started can signal itself, and nothing outside the sandbox is reachable.
func TestAllowSignalsStaysInsideTheSandbox(t *testing.T) {
	sup := Probe()
	if !sup.Available {
		if os.Getenv("NT_REQUIRE_SANDBOX") == "1" {
			t.Fatal("OS enforcement unavailable here (NT_REQUIRE_SANDBOX=1)")
		}
		t.Skip("OS enforcement unavailable here")
	}
	if !sup.Signals {
		exe, _ := os.Executable()
		pol := DefaultPolicy(exe)
		pol.AllowSignals = true
		for _, allow := range []bool{false, true} {
			pol.AllowUnsandboxed = allow
			if _, _, err := Command(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe}); !errors.Is(err, ErrUnavailable) {
				t.Errorf("AllowUnsandboxed=%v: Command = %v, want ErrUnavailable", allow, err)
			}
		}
		t.Skipf("this system cannot keep signals inside a sandbox (%s); refusal verified", sup.Detail)
	}
	got := runSignalsWorker(t, true)
	if runtime.GOOS == "darwin" {
		// The macOS profile does not let a worker start a process, so there
		// is no child to signal; what matters is checked above.
		if !strings.HasPrefix(got["start_child"], "false") {
			t.Errorf("a macOS worker started a process (%v); AllowSignals now needs a rule and a test of its own", got)
		}
		return
	}
	for _, name := range []string{"child_signals_itself", "signal_child"} {
		if got[name] != "true" {
			t.Errorf("%s = %q, want it to work with AllowSignals (all: %v)", name, got[name], got)
		}
	}
}

// Without it nothing changes: a worker cannot signal even its own child.
func TestWithoutAllowSignalsAWorkerSignalsOnlyItself(t *testing.T) {
	if !Available() {
		t.Skip("OS enforcement unavailable here")
	}
	got := runSignalsWorker(t, false)
	if runtime.GOOS == "darwin" {
		return
	}
	if !strings.HasPrefix(got["signal_child"], "false") {
		t.Errorf("signal_child = %q without AllowSignals", got["signal_child"])
	}
	if runtime.GOOS == "linux" && got["child_signals_itself"] != "false" {
		t.Errorf("child_signals_itself = %q; the default Linux filter refuses kill outright", got["child_signals_itself"])
	}
}
