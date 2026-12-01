// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build darwin || linux

package ntconfine

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"nimbleterminal.dev/ntconfine/pkg/confine"
)

const outsideTheSandbox = "which runs outside the sandbox"

func resolvedExecutable(t *testing.T) string {
	t.Helper()
	exe, err := filepath.EvalSymlinks(mustExecutable(t))
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

// A policy that lets the worker write where this program is would let it run
// its own code unconfined the next time the program starts. StartHelper,
// Command and pkg/confine's StartStage refuse it before starting anything.
func TestStartRefusesAPolicyThatCouldRewriteTheHost(t *testing.T) {
	exe := resolvedExecutable(t)
	pol := DefaultPolicy(exe)
	pol.WritePaths = []string{filepath.Dir(exe)}
	cfg := HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe, WorkerArgs: []string{sleepMarker}}
	want := "would let the worker change " + exe + ", " + outsideTheSandbox
	if h, err := StartHelper(cfg); err == nil || !strings.Contains(err.Error(), want) {
		if err == nil {
			_ = h.Close()
		}
		t.Errorf("StartHelper: %v, want %q", err, want)
	}
	if _, _, err := Command(cfg); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("Command: %v, want %q", err, want)
	}
	// A stage outside the write path, so that only this program is in reach.
	stage := filepath.Join(t.TempDir(), "ntconfine-stage")
	if err := os.WriteFile(stage, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	spec := confine.StageSpec{Version: SpecVersion, Policy: pol, WorkerPath: exe, WorkerArgs: []string{sleepMarker}}
	if proc, err := confine.StartStage(stage, nil, spec); err == nil || !strings.Contains(err.Error(), want) {
		if err == nil {
			_ = proc.Close()
		}
		t.Errorf("StartStage: %v, want %q", err, want)
	}
}

// The same for the stage binary, which runs before any confinement: whoever
// rewrote it would control every later worker. On Linux StartHelper refuses
// it; pkg/confine's StartStage refuses it everywhere.
func TestStartRefusesAPolicyThatCouldRewriteTheStage(t *testing.T) {
	exe := resolvedExecutable(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(dir, "ntconfine-stage")
	body, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stage, body, 0o755); err != nil {
		t.Fatal(err)
	}
	pol := DefaultPolicy(exe)
	pol.WritePaths = []string{dir}
	want := "would let the worker change " + stage + ", " + outsideTheSandbox
	if runtime.GOOS == "linux" {
		h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: stage, WorkerArgs: []string{sleepMarker}})
		if err == nil || !strings.Contains(err.Error(), want) {
			if err == nil {
				_ = h.Close()
			}
			t.Errorf("StartHelper: %v, want %q", err, want)
		}
	}
	spec := confine.StageSpec{Version: SpecVersion, Policy: pol, WorkerPath: exe, WorkerArgs: []string{sleepMarker}}
	if proc, err := confine.StartStage(stage, nil, spec); err == nil || !strings.Contains(err.Error(), want) {
		if err == nil {
			_ = proc.Close()
		}
		t.Errorf("StartStage: %v, want %q", err, want)
	}
}

// A stage is often configured by a path that leads through a symbolic link:
// a "current" directory, a name in a bin directory. Whoever can replace the
// link chooses the stage every later worker starts through, under any policy.
// A policy whose write paths hold the link, and not the stage it points at
// today, is refused all the same.
func TestStartRefusesAPolicyThatCouldRepointTheStage(t *testing.T) {
	exe := resolvedExecutable(t)
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	installed, links := filepath.Join(base, "installed"), filepath.Join(base, "links")
	for _, d := range []string{installed, links} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	body, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installed, "ntconfine-stage"), body, 0o755); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(links, "ntconfine-stage")
	if err := os.Symlink(filepath.Join(installed, "ntconfine-stage"), stage); err != nil {
		t.Fatal(err)
	}
	pol := DefaultPolicy(exe)
	pol.WritePaths = []string{links}
	want := "would let the worker replace the symbolic link " + stage
	if runtime.GOOS == "linux" {
		h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: stage, WorkerArgs: []string{sleepMarker}})
		if err == nil || !strings.Contains(err.Error(), want) {
			if err == nil {
				_ = h.Close()
			}
			t.Errorf("StartHelper: %v, want %q", err, want)
		}
	}
	spec := confine.StageSpec{Version: SpecVersion, Policy: pol, WorkerPath: exe, WorkerArgs: []string{sleepMarker}}
	if proc, err := confine.StartStage(stage, nil, spec); err == nil || !strings.Contains(err.Error(), want) {
		if err == nil {
			_ = proc.Close()
		}
		t.Errorf("StartStage: %v, want %q", err, want)
	}
}

// A host in another language starts the stage itself, with no client library
// to check the policy, so the stage refuses on its own a policy that would
// let the worker rewrite the stage.
func TestStageRefusesAPolicyThatCouldRewriteIt(t *testing.T) {
	exe := resolvedExecutable(t)
	pol := DefaultPolicy(exe)
	pol.WritePaths = []string{filepath.Dir(exe)}
	token, err := EncodeStageSpec(StageSpec{Version: SpecVersion, Policy: pol, WorkerPath: exe, WorkerArgs: []string{sleepMarker}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(exe, StageArg, token).CombinedOutput()
	want := "would let the worker change " + exe + ", " + outsideTheSandbox
	if err == nil || !strings.Contains(string(out), want) {
		t.Errorf("stage: %v, output %q; want it to refuse with %q", err, out, want)
	}
}

const linkInMarker = "nt-helper-link-in"

func init() {
	if len(os.Args) >= 4 && os.Args[1] == linkInMarker {
		linkInWorker(os.Args[2], os.Args[3:])
		os.Exit(0)
	}
}

// linkInWorker runs inside the confined worker. It tries to bring each of
// files into dir, which it may write, by a hard link and then by a rename,
// and reports "name=true" for an attempt that worked.
func linkInWorker(dir string, files []string) {
	conn := WorkerConn()
	defer func() { _ = conn.Close() }()
	for i, file := range files {
		_, _ = fmt.Fprintf(conn, "link-%d=%v\n", i, os.Link(file, filepath.Join(dir, fmt.Sprintf("linked-%d", i))) == nil)
		_, _ = fmt.Fprintf(conn, "rename-%d=%v\n", i, os.Rename(file, filepath.Join(dir, fmt.Sprintf("moved-%d", i))) == nil)
	}
	_, _ = fmt.Fprintln(conn, "done")
}

// CheckOutsideWritePaths passes a binary that has a second hard link when
// that link is outside every write path. That holds only while a worker
// cannot bring such a file into its write paths itself: with a hard link of
// its own, or by moving the file. Both are tried on a file the worker may
// read and on one it may not; the files are the worker's own user's, so
// nothing but the sandbox stops it.
func TestWorkerCannotLinkAnOutsideFileIntoItsWritePaths(t *testing.T) {
	if !Available() {
		if os.Getenv("NT_REQUIRE_SANDBOX") == "1" {
			t.Fatal("OS enforcement unavailable here (NT_REQUIRE_SANDBOX=1)")
		}
		t.Skip("OS enforcement unavailable here")
	}
	exe := resolvedExecutable(t)
	real := func(dir string) string {
		resolved, err := filepath.EvalSymlinks(dir)
		if err != nil {
			t.Fatal(err)
		}
		return resolved
	}
	writeDir, readDir, hiddenDir := real(t.TempDir()), real(t.TempDir()), real(t.TempDir())
	files := []string{filepath.Join(readDir, "readable"), filepath.Join(hiddenDir, "hidden")}
	for _, file := range files {
		if err := os.WriteFile(file, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pol := DefaultPolicy(exe, readDir)
	pol.WritePaths = []string{writeDir}
	h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe,
		WorkerArgs: append([]string{linkInMarker, writeDir}, files...)})
	if err != nil {
		t.Fatalf("StartHelper: %v", err)
	}
	defer func() { _ = h.Close() }()
	got, finished := map[string]string{}, false
	sc := bufio.NewScanner(h.Conn)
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
	for _, name := range []string{"link-0", "rename-0", "link-1", "rename-1"} {
		if got[name] != "false" {
			t.Errorf("%s = %q, want false: the worker brought an outside file into its write path (all: %v)", name, got[name], got)
		}
	}
	for _, file := range files {
		if _, err := os.Stat(file); err != nil {
			t.Errorf("%s is gone from where it was: %v", file, err)
		}
	}
	if entries, err := os.ReadDir(writeDir); err != nil || len(entries) != 0 {
		t.Errorf("the write path holds %v (%v), want nothing", entries, err)
	}
}
