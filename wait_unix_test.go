// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build darwin || linux

package ntconfine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"nimbleterminal.dev/ntconfine/pkg/confine"
)

func runWaitChildWorker(mode string) {
	conn := WorkerConn()
	liveness := os.NewFile(4, "liveness")
	cmd := exec.Command(os.Args[0], sleepMarker)
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = []*os.File{liveness}
	if mode == "setsid" {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "start child:", err)
		os.Exit(2)
	}
	_, _ = fmt.Fprintf(conn, "%d\n", cmd.Process.Pid)
	_ = conn.Close()
	_ = liveness.Close()
	os.Exit(0)
}

func startWaitChildHelper(t *testing.T, mode string) (*Helper, *os.File, int) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		t.Fatal(err)
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pr.Close() })

	pol := DefaultPolicy(exe)
	pol.AllowUnsandboxed = true
	h, err := StartHelper(HelperConfig{
		Policy:     pol,
		WorkerPath: exe,
		WorkerArgs: []string{waitChildMarker, mode},
		StagePath:  exe,
		ExtraFiles: []*os.File{pw},
	})
	_ = pw.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })

	line, err := bufio.NewReader(h.Conn).ReadString('\n')
	if err != nil {
		t.Fatalf("worker did not report child pid: %v (stderr %q)", err, h.Stderr())
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || childPID <= 0 {
		t.Fatalf("bad child pid %q: %v", line, err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(childPID, syscall.SIGKILL)
	})
	return h, pr, childPID
}

func TestHelperWaitSweepsInGroupChildAndReturnsNil(t *testing.T) {
	if runtime.GOOS == "darwin" && Available() {
		t.Skip("macOS sandbox profile forbids fork inside a confined worker")
	}
	h, pr, _ := startWaitChildHelper(t, "group")
	start := time.Now()
	state, err := h.Wait(waitCtx(t))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Wait error = %v, want nil (stderr %q)", err, h.Stderr())
	}
	if state == nil || state.ExitCode() != 0 {
		t.Fatalf("Wait state = %v, want exit 0", state)
	}
	if elapsed >= helperWaitDelay {
		t.Fatalf("Wait took %v (>= WaitDelay %v); in-group child was not killed before draining stderr", elapsed, helperWaitDelay)
	}
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(pr)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("pipe read: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-group child survived Helper.Wait")
	}
}

func TestHelperNeverSignalsAfterReap(t *testing.T) {
	var mu sync.Mutex
	type sigObs struct {
		pid   int
		alive bool
		err   error
	}
	var observed []sigObs
	prevHook := onSignalHelperGroup
	onSignalHelperGroup = func(pid int) {
		err := syscall.Kill(pid, 0)
		mu.Lock()
		observed = append(observed, sigObs{pid: pid, alive: err == nil || err == syscall.EPERM, err: err})
		mu.Unlock()
	}
	defer func() { onSignalHelperGroup = prevHook }()

	checkAllPinned := func(t *testing.T, wantPID int) int {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		count := 0
		for _, obs := range observed {
			if obs.pid != wantPID {
				continue
			}
			count++
			if !obs.alive {
				t.Fatalf("signalled process group -%d after pid %d was already reaped (kill(0) = %v)", obs.pid, obs.pid, obs.err)
			}
		}
		return count
	}

	t.Run("exiting_worker_Wait_then_Close", func(t *testing.T) {
		mu.Lock()
		observed = nil
		mu.Unlock()

		h := startWaitHelper(t, exitMarker, "0")
		pid := h.PID()
		state, err := h.Wait(waitCtx(t))
		if err != nil || state == nil || state.ExitCode() != 0 {
			t.Fatalf("Wait = (%v, %v), want exit 0", state, err)
		}
		beforeClose := checkAllPinned(t, pid)
		if beforeClose == 0 {
			t.Fatal("expected group sweep while worker zombie was still pinned")
		}
		if err := h.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if afterClose := checkAllPinned(t, pid); afterClose != beforeClose {
			t.Fatalf("Close signalled pid %d after Wait had already reaped it (%d -> %d)", pid, beforeClose, afterClose)
		}
	})

	if runtime.GOOS == "darwin" && Available() {
		return // macOS sandbox forbids fork inside confined workers
	}

	prevDelay := helperWaitDelay
	helperWaitDelay = 150 * time.Millisecond
	defer func() { helperWaitDelay = prevDelay }()

	t.Run("setsid_stderr_holder_Wait_then_Close", func(t *testing.T) {
		mu.Lock()
		observed = nil
		mu.Unlock()

		h, _, _ := startWaitChildHelper(t, "setsid")
		pid := h.PID()
		state, err := h.Wait(waitCtx(t))
		if err != nil {
			t.Fatalf("Wait returned %v, want nil for exit 0 even when setsid child holds stderr", err)
		}
		if state == nil || state.ExitCode() != 0 {
			t.Fatalf("Wait state = %v, want exit 0", state)
		}
		beforeClose := checkAllPinned(t, pid)
		if beforeClose == 0 {
			t.Fatal("expected pre-reap sweep")
		}
		if err := h.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if afterClose := checkAllPinned(t, pid); afterClose != beforeClose {
			t.Fatalf("Close signalled pid %d after reap (%d -> %d)", pid, beforeClose, afterClose)
		}
	})

	t.Run("setsid_stderr_holder_Close_only", func(t *testing.T) {
		mu.Lock()
		observed = nil
		mu.Unlock()

		h, _, _ := startWaitChildHelper(t, "setsid")
		pid := h.PID()
		// Give the worker time to exit into a zombie while its setsid child keeps stderr open.
		time.Sleep(50 * time.Millisecond)
		if err := h.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if n := checkAllPinned(t, pid); n == 0 {
			t.Fatal("expected pre-reap signal during Close")
		}
	})
}

// TestHelperCloseDuringWaitDelayDoesNotSignalReapedPID exercises the exact H1/N2
// interleaving on both macOS and Linux: the worker exits 0 while a setsid
// grandchild holds stderr open for WaitDelay, Wait reaps the zombie and blocks
// draining stderr, and Close runs mid-drain after the worker PID is already
// gone from the process table.
func TestHelperCloseDuringWaitDelayDoesNotSignalReapedPID(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		t.Fatal(err)
	}

	fds, err := socketpairCloexec()
	if err != nil {
		t.Fatal(err)
	}
	_ = syscall.SetNonblock(fds[0], true)
	ours := os.NewFile(uintptr(fds[0]), "host")
	theirs := os.NewFile(uintptr(fds[1]), "child")

	pr, pw, err := os.Pipe()
	if err != nil {
		_ = ours.Close()
		_ = theirs.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pr.Close() })

	stderr := confine.NewBoundedBuffer(1024)
	cmd := exec.Command(exe, waitChildMarker, "setsid")
	cmd.Stderr = stderr
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{theirs, pw}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = 250 * time.Millisecond

	var mu sync.Mutex
	var postReapSignals int
	swept := make(chan struct{}, 1)
	var targetPID int

	prevHook := onSignalHelperGroup
	onSignalHelperGroup = func(pid int) {
		err := syscall.Kill(pid, 0)
		mu.Lock()
		if targetPID == 0 || pid == targetPID {
			if err != nil && !errors.Is(err, syscall.EPERM) {
				postReapSignals++
			}
			select {
			case swept <- struct{}{}:
			default:
			}
		}
		mu.Unlock()
	}
	defer func() { onSignalHelperGroup = prevHook }()

	if err := cmd.Start(); err != nil {
		_ = ours.Close()
		_ = theirs.Close()
		_ = pw.Close()
		t.Fatal(err)
	}
	_ = theirs.Close()
	_ = pw.Close()

	mu.Lock()
	targetPID = cmd.Process.Pid
	mu.Unlock()

	waitExit, err := openExitWatch(cmd.Process.Pid)
	if err != nil {
		killHelperProcess(cmd.Process)
		_ = cmd.Wait()
		_ = ours.Close()
		t.Fatal(err)
	}
	h := &Helper{
		Conn:     ours,
		cmd:      cmd,
		stderr:   stderr,
		waitExit: waitExit,
	}
	t.Cleanup(func() { _ = h.Close() })

	line, err := bufio.NewReader(h.Conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read setsid child pid: %v", err)
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || childPID <= 0 {
		t.Fatalf("bad child pid %q: %v", line, err)
	}
	t.Cleanup(func() { _ = syscall.Kill(childPID, syscall.SIGKILL) })

	type waitRes struct {
		state *os.ProcessState
		err   error
	}
	waitCh := make(chan waitRes, 1)
	go func() {
		st, werr := h.Wait(waitCtx(t))
		waitCh <- waitRes{st, werr}
	}()

	select {
	case <-swept:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for pre-reap sweep")
	}

	// Wait until cmd.Wait has actually reaped the zombie (kill(pid, 0) == ESRCH)
	// while still inside its 250ms WaitDelay stderr drain.
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		if errors.Is(syscall.Kill(cmd.Process.Pid, 0), syscall.ESRCH) {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !errors.Is(syscall.Kill(cmd.Process.Pid, 0), syscall.ESRCH) {
		t.Fatal("worker zombie was not reaped before WaitDelay expired")
	}

	// Call Close while Wait is mid-WaitDelay after the PID has been freed.
	if err := h.Close(); err != nil {
		t.Fatalf("Close during WaitDelay: %v", err)
	}
	res := <-waitCh
	if res.err != nil {
		t.Fatalf("Wait error = %v, want nil (ErrWaitDelay must map to nil on exit 0)", res.err)
	}
	if res.state == nil || res.state.ExitCode() != 0 {
		t.Fatalf("Wait state = %v, want exit 0", res.state)
	}
	mu.Lock()
	bad := postReapSignals
	mu.Unlock()
	if bad != 0 {
		t.Fatalf("signalled reaped process group %d time(s) during WaitDelay", bad)
	}
}

func TestHelperWaitDoesNotReturnWhileWorkerStopped(t *testing.T) {
	h := startWaitHelper(t, sleepMarker)
	pid := h.PID()
	done := make(chan error, 1)
	go func() {
		_, err := h.Wait(waitCtx(t))
		done <- err
	}()
	time.Sleep(30 * time.Millisecond)
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		t.Fatalf("SIGSTOP: %v", err)
	}
	defer func() { _ = syscall.Kill(pid, syscall.SIGCONT) }()

	select {
	case err := <-done:
		t.Fatalf("Wait returned early on SIGSTOP: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	if err := h.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-done:
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Wait after Close = %v, want killed error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not return after Close")
	}
}

func TestHelperWaitWithAllowMetadata(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("AllowMetadata outer stage is Linux-only")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		t.Fatal(err)
	}
	pol := DefaultPolicy(exe)
	pol.AllowMetadata = true
	cfg := HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe}
	if err := MetadataAvailable(cfg); err != nil {
		t.Skipf("AllowMetadata unavailable here: %v", err)
	}
	for _, tc := range []struct {
		arg  string
		code int
	}{{"0", 0}, {"7", 7}} {
		cfg.WorkerArgs = []string{exitMarker, tc.arg}
		h, err := StartHelper(cfg)
		if err != nil {
			t.Fatal(err)
		}
		state, werr := h.Wait(waitCtx(t))
		_ = h.Close()
		if state == nil || state.ExitCode() != tc.code {
			t.Fatalf("exit %s: state = %v (err %v, stderr %q)", tc.arg, state, werr, h.Stderr())
		}
		var exitErr *exec.ExitError
		if tc.code == 0 && werr != nil {
			t.Fatalf("exit 0: Wait error = %v, want nil", werr)
		}
		if tc.code != 0 && !errors.As(werr, &exitErr) {
			t.Fatalf("exit %s: Wait error = %v, want *exec.ExitError", tc.arg, werr)
		}
	}
}
