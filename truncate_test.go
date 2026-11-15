// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build unix

package ntconfine

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const truncateMarker = "nt-helper-truncate"

// truncateWorker runs inside the confined worker and tries to write files
// the ordinary way. args: a directory it may write, and a file it may only
// read. It reports each attempt as "name=true" or "name=false: reason".
func truncateWorker(args []string) {
	conn := WorkerConn()
	defer func() { _ = conn.Close() }()
	report := func(name string, err error) {
		if err == nil {
			_, _ = fmt.Fprintf(conn, "%s=true\n", name)
		} else {
			_, _ = fmt.Fprintf(conn, "%s=false: %v\n", name, err)
		}
	}
	dir, readOnly := args[0], args[1]
	target := filepath.Join(dir, "out.txt")

	// os.WriteFile opens with O_WRONLY|O_CREATE|O_TRUNC, as most programs do.
	report("write_new", os.WriteFile(target, []byte("first version, the longer one"), 0o600))
	report("overwrite", os.WriteFile(target, []byte("second"), 0o600))
	report("truncate_call", os.Truncate(target, 3))

	// A file the worker may read but not write must survive both.
	f, err := os.OpenFile(readOnly, os.O_RDONLY|os.O_TRUNC, 0)
	if err == nil {
		_ = f.Close()
	}
	report("trunc_readonly_open", err)
	report("trunc_readonly_call", os.Truncate(readOnly, 0))
	_, _ = fmt.Fprintln(conn, "done")
}

func runTruncateWorker(t *testing.T, allow bool) (got map[string]string, target, readOnly string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	real := func(dir string) string {
		if r, err := filepath.EvalSymlinks(dir); err == nil {
			return r
		}
		return dir
	}
	writeDir, readDir := real(t.TempDir()), real(t.TempDir())
	readOnly = filepath.Join(readDir, "keep.txt")
	if err := os.WriteFile(readOnly, []byte("must survive"), 0o600); err != nil {
		t.Fatal(err)
	}
	pol := DefaultPolicy(exe, readOnly)
	pol.WritePaths = []string{writeDir}
	pol.AllowTruncate = allow
	h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe, WorkerArgs: []string{truncateMarker, writeDir, readOnly}})
	if err != nil {
		t.Fatalf("StartHelper: %v", err)
	}
	defer func() { _ = h.Close() }()
	got = map[string]string{}
	sc := bufio.NewScanner(h.Conn)
	for sc.Scan() {
		if sc.Text() == "done" {
			return got, filepath.Join(writeDir, "out.txt"), readOnly
		}
		name, value, _ := strings.Cut(sc.Text(), "=")
		got[name] = value
	}
	t.Fatalf("worker ended early; got %v; stderr %q", got, h.Stderr())
	return nil, "", ""
}

// With AllowTruncate a worker writes files the ordinary way inside its
// writable paths, and still cannot truncate a file it may only read.
func TestAllowTruncateLetsAWorkerWriteFilesNormally(t *testing.T) {
	if !Available() {
		if os.Getenv("NTCONFINE_REQUIRE_SANDBOX") == "1" {
			t.Fatal("OS enforcement unavailable here (NTCONFINE_REQUIRE_SANDBOX=1)")
		}
		t.Skip("OS enforcement unavailable here")
	}
	got, target, readOnly := runTruncateWorker(t, true)
	for _, name := range []string{"write_new", "overwrite", "truncate_call"} {
		if got[name] != "true" {
			t.Errorf("%s = %q, want it to succeed in a writable path", name, got[name])
		}
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "sec" {
		t.Errorf("file in the writable path = %q, %v; want the overwritten, then truncated, content", b, err)
	}
	for _, name := range []string{"trunc_readonly_open", "trunc_readonly_call"} {
		if !strings.HasPrefix(got[name], "false") {
			t.Errorf("%s = %q: a read-only file was truncated", name, got[name])
		}
	}
	if b, err := os.ReadFile(readOnly); err != nil || string(b) != "must survive" {
		t.Errorf("the read-only file is now %q, %v", b, err)
	}
}

// Without it, Linux refuses every open with O_TRUNC, as it always has.
func TestWithoutAllowTruncateLinuxRefusesOTrunc(t *testing.T) {
	if !Available() {
		t.Skip("OS enforcement unavailable here")
	}
	got, _, readOnly := runTruncateWorker(t, false)
	if b, err := os.ReadFile(readOnly); err != nil || string(b) != "must survive" {
		t.Errorf("the read-only file is now %q, %v", b, err)
	}
	for _, name := range []string{"trunc_readonly_open", "trunc_readonly_call"} {
		if !strings.HasPrefix(got[name], "false") {
			t.Errorf("%s = %q: a read-only file was truncated", name, got[name])
		}
	}
	if runtime.GOOS != "linux" {
		return // only the Linux syscall filter has this second layer
	}
	for _, name := range []string{"write_new", "overwrite", "truncate_call"} {
		if !strings.HasPrefix(got[name], "false") {
			t.Errorf("%s = %q without AllowTruncate; the default filter should refuse it", name, got[name])
		}
	}
}
