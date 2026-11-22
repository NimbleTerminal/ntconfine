// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build darwin || linux

package ntconfine

import (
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
