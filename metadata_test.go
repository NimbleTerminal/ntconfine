// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build unix

package ntconfine

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

const metadataMarker = "nt-helper-metadata"

func init() {
	if len(os.Args) >= 2 && os.Args[1] == metadataMarker {
		metadataWorker(os.Args[2:])
		os.Exit(0)
	}
}

// metadataWorker runs inside the confined worker. args: a directory it may
// write, and a file it may only read (owned by the same user, so nothing but
// the sandbox stops it). It reports each attempt as "name=true" or
// "name=false: reason".
func metadataWorker(args []string) {
	conn := WorkerConn()
	defer func() { _ = conn.Close() }()
	report := func(name string, err error) {
		if err == nil {
			_, _ = fmt.Fprintf(conn, "%s=true\n", name)
		} else {
			_, _ = fmt.Fprintf(conn, "%s=false: %v\n", name, err)
		}
	}
	dir, outside := args[0], args[1]
	mine := filepath.Join(dir, "mine.txt")
	then := time.Unix(1_000_000_000, 0)

	report("in_create", os.WriteFile(mine, []byte("x"), 0o600))
	report("in_chmod", os.Chmod(mine, 0o755))
	report("in_utimes", os.Chtimes(mine, then, then))
	report("in_chown_self", os.Chown(mine, os.Getuid(), os.Getgid()))
	if f, err := os.Open(mine); err == nil {
		report("in_fchmod", f.Chmod(0o700))
		_ = f.Close()
	}
	// Relative to HelperConfig.Dir (writeDir), checking that cwd is on the
	// writable bind mount rather than stranded on the read-only mount beneath.
	report("in_rel_create", os.WriteFile("rel.txt", []byte("x"), 0o600))
	report("in_rel_chmod", os.Chmod("rel.txt", 0o755))
	// The bits that would make the file run as this user for anyone.
	report("in_chmod_setuid", syscall.Chmod(mine, 0o4755))
	report("in_chmod_setgid", syscall.Chmod(mine, 0o2755))

	report("out_chmod", os.Chmod(outside, 0o644))
	report("out_utimes", os.Chtimes(outside, then, then))
	report("out_chown_self", os.Chown(outside, os.Getuid(), os.Getgid()))
	if f, err := os.Open(outside); err == nil {
		report("out_fchmod", f.Chmod(0o644)) // by descriptor, not by path
		_ = f.Close()
	} else {
		report("out_open_for_fchmod", err)
	}
	report("out_write", os.WriteFile(outside, []byte("changed"), 0o600))
	// Standard input is /dev/null, opened by the host. Root owns it, so a
	// worker running as root is refused only by the sandbox. The mode is the
	// one it has, so nothing changes where this is not refused.
	report("out_fchmod_stdin", syscall.Fchmod(0, 0o666))
	for name, extra := range platformMetadataEscapes(dir, outside) {
		report(name, extra)
	}
	_, _ = fmt.Fprintf(conn, "uid=%d\n", os.Getuid())
	_, _ = fmt.Fprintln(conn, "done")
}

type metadataRun struct {
	got           map[string]string
	mine, outside string
}

func runMetadataWorker(t *testing.T, allow bool) metadataRun {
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
	dangling := filepath.Join(real(t.TempDir()), "dangling")
	if err := os.Symlink(filepath.Join(writeDir, "missing-target"), dangling); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(readDir, "theirs.txt")
	if err := os.WriteFile(outside, []byte("must survive"), 0o600); err != nil {
		t.Fatal(err)
	}
	pol := DefaultPolicy(exe, outside)
	pol.WritePaths = []string{writeDir, dangling}
	pol.AllowTruncate = true
	pol.AllowMetadata = allow
	h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe, Dir: writeDir, WorkerArgs: []string{metadataMarker, writeDir, outside}})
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
	// Whatever the worker reported, the file outside must be as it was.
	st, err := os.Stat(outside)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("the file outside the writable path now has mode %v", st.Mode().Perm())
	}
	if st.ModTime().Unix() == 1_000_000_000 {
		t.Error("the file outside the writable path had its times changed")
	}
	if b, _ := os.ReadFile(outside); string(b) != "must survive" {
		t.Errorf("the file outside the writable path now holds %q", b)
	}
	for name, result := range got {
		if strings.HasPrefix(name, "out_") && !strings.HasPrefix(result, "false") {
			t.Errorf("%s = %q: a file outside the writable path was changed", name, result)
		}
	}
	return metadataRun{got, filepath.Join(writeDir, "mine.txt"), outside}
}

// With AllowMetadata a worker can change the mode, times and owner of what
// it may write, and of nothing else, by path or by a descriptor it opens.
func TestAllowMetadataStaysInsideWritePaths(t *testing.T) {
	if !Available() {
		if os.Getenv("NT_REQUIRE_SANDBOX") == "1" {
			t.Fatal("OS enforcement unavailable here (NT_REQUIRE_SANDBOX=1)")
		}
		t.Skip("OS enforcement unavailable here")
	}
	exe, _ := os.Executable()
	if err := MetadataAvailable(HelperConfig{StagePath: exe}); err != nil {
		// A system that cannot set this up must refuse, with or without
		// AllowUnsandboxed, and say why.
		pol := DefaultPolicy(exe)
		pol.AllowMetadata = true
		for _, allow := range []bool{false, true} {
			pol.AllowUnsandboxed = allow
			if _, _, cerr := Command(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe}); !errors.Is(cerr, ErrUnavailable) {
				t.Errorf("AllowUnsandboxed=%v: Command = %v, want ErrUnavailable", allow, cerr)
			}
		}
		if os.Getenv("NT_REQUIRE_METADATA") == "1" {
			t.Fatalf("AllowMetadata unavailable here (NT_REQUIRE_METADATA=1): %v", err)
		}
		t.Skipf("refusal verified; this system cannot do it: %v", err)
	}
	r := runMetadataWorker(t, true)
	for _, name := range []string{"in_create", "in_chmod", "in_utimes", "in_chown_self", "in_fchmod", "in_rel_create", "in_rel_chmod"} {
		if r.got[name] != "true" {
			t.Errorf("%s = %q, want it to work inside the writable path (all: %v)", name, r.got[name], r.got)
		}
	}
	if runtime.GOOS == "linux" {
		for _, name := range []string{"in_chmod_setuid", "in_chmod_setgid"} {
			if !strings.HasPrefix(r.got[name], "false") {
				t.Errorf("%s = %q: the worker set a set-ID bit", name, r.got[name])
			}
		}
		if want := fmt.Sprint(os.Getuid()); r.got["uid"] != want {
			t.Errorf("the worker ran as uid %s, want %s", r.got["uid"], want)
		}
		if got := r.got["capabilities"]; got != "false: none" {
			t.Errorf("the worker's capabilities: %q, want none", got)
		}
	}
	st, err := os.Stat(r.mine)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" && (st.Mode().Perm() != 0o700 || st.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0) {
		t.Errorf("the worker's own file has mode %v, want -rwx------", st.Mode())
	}
	if runtime.GOOS != "linux" {
		t.Logf("set-ID bits are not filtered off Linux: setuid %q, setgid %q, final mode %v", r.got["in_chmod_setuid"], r.got["in_chmod_setgid"], st.Mode())
	}
	if st.ModTime().Unix() != 1_000_000_000 {
		t.Errorf("the worker's own file has time %v, want the one it set", st.ModTime())
	}
}

// Without it, Linux refuses every one of these calls, as it always has.
func TestWithoutAllowMetadataLinuxRefusesIt(t *testing.T) {
	if !Available() {
		t.Skip("OS enforcement unavailable here")
	}
	r := runMetadataWorker(t, false)
	if runtime.GOOS != "linux" {
		return // the macOS profile already confines these to WritePaths
	}
	for _, name := range []string{"in_chmod", "in_utimes", "in_chown_self", "in_fchmod"} {
		if !strings.HasPrefix(r.got[name], "false") {
			t.Errorf("%s = %q without AllowMetadata; the default filter should refuse it", name, r.got[name])
		}
	}
}
