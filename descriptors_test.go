// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build darwin || linux

package ntconfine

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

const descriptorsMarker = "nt-helper-descriptors"

func init() {
	if len(os.Args) >= 2 && os.Args[1] == descriptorsMarker {
		// Inside the worker: say which of the named descriptors it has.
		for _, a := range os.Args[2:] {
			fd, _ := strconv.Atoi(a)
			var st syscall.Stat_t
			state := "open"
			if err := syscall.Fstat(fd, &st); err != nil {
				state = "closed"
			}
			fmt.Printf("fd%d=%s\n", fd, state)
		}
		os.Exit(0)
	}
}

// The stage hands the worker the descriptors the launch contract names, up
// to the spec descriptor, and nothing above it: a host, or a library in it,
// may leave descriptors open without close-on-exec, and those must not reach
// the worker. Here the host passes an intended descriptor at 3, the spec at
// 4, and a stray one at 5, as a C or Rust host that forgot one would.
func TestStagePassesOnlyContractDescriptors(t *testing.T) {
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
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		t.Fatal(err)
	}
	pipe := func() (*os.File, *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
		return r, w
	}
	intended, _ := pipe()
	stray, _ := pipe()
	specR, specW := pipe()
	spec, err := EncodeStageSpec(StageSpec{Policy: DefaultPolicy(exe), WorkerPath: exe, WorkerArgs: []string{descriptorsMarker, "3", "5"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := specW.WriteString(spec); err != nil {
		t.Fatal(err)
	}
	_ = specW.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, exe, StageArg, "fd:4")
	cmd.ExtraFiles = []*os.File{intended, specR, stray} // 3, 4, 5
	cmd.Env = []string{}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("stage: %v; stderr %q", err, stderr.String())
	}
	if want := "fd3=open\nfd5=closed\n"; stdout.String() != want {
		t.Errorf("worker saw %q, want %q; stderr %q", stdout.String(), want, stderr.String())
	}
}
