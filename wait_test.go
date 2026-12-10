// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func startWaitHelper(t *testing.T, args ...string) *Helper {
	t.Helper()
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("StartHelper needs darwin or linux")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		t.Fatal(err)
	}
	pol := DefaultPolicy(exe)
	pol.AllowUnsandboxed = true
	h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, WorkerArgs: args, StagePath: exe})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func waitCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestHelperWaitReportsExitStatus(t *testing.T) {
	for _, tc := range []struct {
		arg  string
		code int
	}{{"0", 0}, {"7", 7}} {
		h := startWaitHelper(t, exitMarker, tc.arg)
		state, err := h.Wait(waitCtx(t))
		if state == nil {
			t.Fatalf("exit %s: Wait returned no state (err %v, stderr %q)", tc.arg, err, h.Stderr())
		}
		if got := state.ExitCode(); got != tc.code {
			t.Fatalf("exit %s: ExitCode() = %d (stderr %q)", tc.arg, got, h.Stderr())
		}
		var exitErr *exec.ExitError
		if tc.code == 0 && err != nil {
			t.Fatalf("exit 0: Wait error = %v, want nil", err)
		}
		if tc.code != 0 && !errors.As(err, &exitErr) {
			t.Fatalf("exit %s: Wait error = %v, want *exec.ExitError", tc.arg, err)
		}
		// A second Wait and a Close after the reap report the same and do not block.
		again, err2 := h.Wait(waitCtx(t))
		if again != state || !errors.Is(err2, err) {
			t.Fatalf("exit %s: second Wait = (%v, %v), want (%v, %v)", tc.arg, again, err2, state, err)
		}
		if err := h.Close(); err != nil {
			t.Fatalf("exit %s: Close after Wait: %v", tc.arg, err)
		}
	}
}

func TestHelperWaitHonorsContextAndLeavesWorkerRunning(t *testing.T) {
	h := startWaitHelper(t, waitEchoMarker)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	state, err := h.Wait(ctx)
	if state != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait = (%v, %v), want (nil, deadline exceeded)", state, err)
	}
	// Prove the worker is genuinely still running and answering on Conn.
	if _, err := h.Conn.Write([]byte("?")); err != nil {
		t.Fatalf("write to worker after Wait timeout: %v (stderr %q)", err, h.Stderr())
	}
	line, err := bufio.NewReader(h.Conn).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "alive" {
		t.Fatalf("read from worker after Wait timeout = (%q, %v), want alive", line, err)
	}
	// Close stops it, and Wait then reports how it ended.
	if err := h.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	state, err = h.Wait(waitCtx(t))
	if state == nil || state.Success() || err == nil {
		t.Fatalf("Wait after Close = (%v, %v), want the state of a killed worker", state, err)
	}
}

func TestHelperWaitUnblocksWhenClosedConcurrently(t *testing.T) {
	h := startWaitHelper(t, sleepMarker)
	got := make(chan error, 1)
	go func() {
		_, err := h.Wait(waitCtx(t))
		got <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if err := h.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-got:
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Wait = %v, want the error of a killed worker", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Wait did not return after Close")
	}
}

func TestHelperWaitOnNilHelper(t *testing.T) {
	var h *Helper
	if _, err := h.Wait(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Wait on nil Helper = %v, want ErrUnavailable", err)
	}
}
