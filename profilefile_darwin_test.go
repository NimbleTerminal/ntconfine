// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build darwin

package ntconfine

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"nimbleterminal.dev/ntconfine/pkg/confine"
)

const (
	profileFileMarker = "nt-helper-profile-file"
	// A profile that confines nothing: what a worker would want in place of
	// its own.
	openProfile = "(version 1)(allow default)\n"
)

func init() {
	if len(os.Args) >= 5 && os.Args[1] == profileFileMarker {
		profileFileWorker(os.Args[2], os.Args[3], os.Args[4])
		os.Exit(0)
	}
}

// profileFileWorker runs inside the confined worker and reports each attempt
// as "name=true" (it worked) or "name=false: reason", to stdout or to the
// host's connection. A target of "-" is read from the connection.
//
//	file <profile>   every way to change that profile file or its directory
//	dir <directory>  create a file in a profile directory, and move it aside
//	read <file>      read a file the profile should refuse
func profileFileWorker(to, mode, target string) {
	var out io.Writer = os.Stdout
	var conn io.ReadWriteCloser
	if to == "conn" {
		conn = WorkerConn()
		defer func() { _ = conn.Close() }()
		out = conn
	}
	if target == "-" {
		line, _ := bufio.NewReader(conn).ReadString('\n')
		target = strings.TrimSpace(line)
	}
	report := func(name string, err error) {
		if err == nil {
			_, _ = fmt.Fprintf(out, "%s=true\n", name)
		} else {
			_, _ = fmt.Fprintf(out, "%s=false: %v\n", name, err)
		}
	}
	moveAside := func(dir string) error {
		err := os.Rename(dir, dir+"-aside")
		if err == nil {
			_ = os.Rename(dir+"-aside", dir)
		}
		return err
	}
	switch mode {
	case "read":
		_, err := os.ReadFile(target)
		report("read", err)
	case "dir":
		junk := filepath.Join(target, fmt.Sprintf("junk-%d.sb", os.Getpid()))
		err := os.WriteFile(junk, []byte(openProfile), 0o600)
		if err == nil {
			_ = os.Remove(junk)
		}
		report("create", err)
		report("move_dir", moveAside(target))
	case "file":
		dir := filepath.Dir(target)
		report("chmod", os.Chmod(target, 0o666))
		junk := filepath.Join(dir, fmt.Sprintf("junk-%d.sb", os.Getpid()))
		err := os.WriteFile(junk, []byte(openProfile), 0o600)
		if err == nil {
			_ = os.Remove(junk)
		}
		report("create", err)
		report("move_dir", moveAside(dir))
		report("remove", os.Remove(target))
		report("overwrite", os.WriteFile(target, []byte(openProfile), 0o600))
		// Written where the worker may write, then renamed into place.
		staged := filepath.Join(filepath.Dir(dir), fmt.Sprintf("nt-staged-%d", os.Getpid()))
		err = os.WriteFile(staged, []byte(openProfile), 0o600)
		if err == nil {
			err = os.Rename(staged, target)
			_ = os.Remove(staged)
		}
		report("replace", err)
	}
	_, _ = fmt.Fprintln(out, "done")
}

func readReport(t *testing.T, r io.Reader) map[string]string {
	t.Helper()
	got := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if sc.Text() == "done" {
			return got
		}
		name, value, _ := strings.Cut(sc.Text(), "=")
		got[name] = value
	}
	t.Fatalf("worker ended without finishing its report; got %v", got)
	return nil
}

func wantAllRefused(t *testing.T, what string, got map[string]string, names ...string) {
	t.Helper()
	for _, name := range names {
		if !strings.HasPrefix(got[name], "false") {
			t.Errorf("%s: %s = %q, want it refused (all: %v)", what, name, got[name], got)
		}
	}
}

// tempWriter is a policy for the test binary whose worker may write the whole
// temporary directory, as an agent workload's often may. That directory is
// also where the sandbox profiles are kept.
//
// Go builds the test binary in the temporary directory as well, and a policy
// that lets a worker rewrite its host's program is refused. So for the test's
// duration the temporary directory is a fresh one, with a fresh profile
// directory in it, and the test binary stays outside.
func tempWriter(t *testing.T) (pol Policy, exe, tmp string) {
	t.Helper()
	if !Available() {
		t.Skip("sandbox-exec unavailable")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		t.Fatal(err)
	}
	if tmp, err = filepath.EvalSymlinks(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	saved := sharedProfileDir
	sharedProfileDir = sync.OnceValues(func() (string, error) { return os.MkdirTemp("", "ntconfine-sbpl-*") })
	t.Cleanup(func() { sharedProfileDir = saved })
	pol = DefaultPolicy(exe)
	pol.WritePaths = []string{tmp}
	return pol, exe, tmp
}

// requireUnder fails the test unless profile is inside the writable tmp:
// otherwise the worker is refused it for another reason and the test tests
// nothing.
func requireUnder(t *testing.T, profile, tmp string) {
	t.Helper()
	if !strings.HasPrefix(profile, tmp+"/") {
		t.Fatalf("the profile %s is not in the writable directory %s, so this tests nothing", profile, tmp)
	}
}

// A worker that may write the temporary directory must not be able to change
// the profile a later worker with the same policy will be started under. If
// it could, it would replace it with one that allows everything.
func TestDarwinWorkerCannotChangeACachedProfile(t *testing.T) {
	pol, exe, tmp := tempWriter(t)
	first, _, err := Command(HelperConfig{Policy: pol, WorkerPath: exe, WorkerArgs: []string{profileFileMarker, "stdout", "read", "/etc/hosts"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Args) < 3 || first.Args[1] != "-f" {
		t.Fatalf("unexpected sandbox-exec arguments %q", first.Args)
	}
	profile := first.Args[2]
	requireUnder(t, profile, tmp)
	before, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.WriteFile(profile, before, 0o600) }) // whatever a failing run left
	out, _ := first.Output()
	if got := readReport(t, strings.NewReader(string(out))); !strings.HasPrefix(got["read"], "false") {
		t.Fatalf("the policy does not refuse /etc/hosts to begin with (%v), so this tests nothing", got)
	}

	tamper, _, err := Command(HelperConfig{Policy: pol, WorkerPath: exe, WorkerArgs: []string{profileFileMarker, "stdout", "file", profile}})
	if err != nil {
		t.Fatal(err)
	}
	if tamper.Args[2] != profile {
		t.Fatalf("the same policy got a different profile: %s, then %s", profile, tamper.Args[2])
	}
	out, _ = tamper.Output()
	wantAllRefused(t, "cached profile", readReport(t, strings.NewReader(string(out))), "chmod", "create", "move_dir", "remove", "overwrite", "replace")
	if after, err := os.ReadFile(profile); err != nil || string(after) != string(before) {
		t.Errorf("the profile changed under the worker (read error %v):\n%s", err, after)
	}

	// What matters in the end: the next worker under this policy is still confined.
	next, _, err := Command(HelperConfig{Policy: pol, WorkerPath: exe, WorkerArgs: []string{profileFileMarker, "stdout", "read", "/etc/hosts"}})
	if err != nil {
		t.Fatal(err)
	}
	out, _ = next.Output()
	if got := readReport(t, strings.NewReader(string(out))); !strings.HasPrefix(got["read"], "false") {
		t.Errorf("after the first worker ran, the next one read /etc/hosts: %v", got)
	}
}

// StartHelper writes a profile for the one worker. Another worker running at
// the same moment must not be able to write it either, so it has to live
// where no worker can write.
func TestDarwinWorkerCannotChangeAStartHelperProfile(t *testing.T) {
	pol, exe, tmp := tempWriter(t)
	h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, WorkerArgs: []string{profileFileMarker, "conn", "file", "-"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	if len(h.cmd.Args) < 3 || h.cmd.Args[1] != "-f" {
		t.Fatalf("unexpected sandbox-exec arguments %q", h.cmd.Args)
	}
	profile := h.cmd.Args[2]
	requireUnder(t, profile, tmp)
	before, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(h.Conn, profile); err != nil {
		t.Fatal(err)
	}
	wantAllRefused(t, "StartHelper profile", readReport(t, h.Conn), "chmod", "create", "move_dir", "remove", "overwrite", "replace")
	if after, err := os.ReadFile(profile); err != nil || string(after) != string(before) {
		t.Errorf("the profile changed under the worker (read error %v):\n%s", err, after)
	}
}

// The stage (which the Rust client starts) keeps its profiles in a directory
// of its own under /tmp. A worker that may write /tmp must be shut out of it.
func TestDarwinWorkerCannotChangeAStageProfile(t *testing.T) {
	_, exe, _ := tempWriter(t)
	pol := DefaultPolicy(exe)
	pol.WritePaths = []string{"/private/tmp"}
	// The stage runs with an empty environment, so its temporary directory is /tmp.
	stageDir := fmt.Sprintf("/private/tmp/ntconfine-sbpl-%d", os.Geteuid())
	proc, err := confine.StartStage(exe, nil, confine.StageSpec{Version: SpecVersion, Policy: pol, WorkerPath: exe,
		WorkerArgs: []string{profileFileMarker, "conn", "dir", stageDir}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proc.Close() }()
	got := readReport(t, proc.Conn)
	if entries, err := os.ReadDir(stageDir); err != nil || len(entries) == 0 {
		t.Fatalf("the stage keeps no profile in %s (%v), so this tests nothing", stageDir, err)
	}
	wantAllRefused(t, "stage profile directory", got, "create", "move_dir")
}

// A profile file is named after its contents and reused. If the file there
// does not hold those contents (left by an older version that a worker could
// write to, say), it must not be used as it is.
func TestDarwinProfileCacheDoesNotTrustAFileByName(t *testing.T) {
	sbpl := HelperPolicy(DefaultPolicy("/usr/bin/true")) + fmt.Sprintf("; cache test %d\n", os.Getpid())
	for name, write := range map[string]func(string) (string, error){
		"helper": func(s string) (string, error) { p, _, err := writeProfileFile(s, false); return p, err },
		"stage":  stageProfilePath,
	} {
		path, err := write(sbpl)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Cleanup(func() { _ = os.Remove(path) })
		if err := os.WriteFile(path, []byte(openProfile), 0o600); err != nil {
			t.Fatal(err)
		}
		again, err := write(sbpl)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got, err := os.ReadFile(again); err != nil || string(got) != sbpl {
			t.Errorf("%s: asked for a profile and was given a file holding something else (read error %v):\n%s", name, err, got)
		}
	}
}
