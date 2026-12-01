// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build darwin || linux

package confine

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writableFixture makes dir/bin/stage, an executable file, and an empty
// dir/other, and returns dir with symbolic links resolved.
func writableFixture(t *testing.T) (dir, bin string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"bin", "other"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	bin = filepath.Join(dir, "bin", "stage")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, bin
}

// A write path covers a file when it is the file, or a directory above it,
// however it is named.
func TestCheckOutsideWritePaths(t *testing.T) {
	dir, bin := writableFixture(t)
	link := filepath.Join(dir, "other", "to-bin")
	if err := os.Symlink(filepath.Join(dir, "bin"), link); err != nil {
		t.Fatal(err)
	}
	binLink := filepath.Join(dir, "other", "stage-link")
	if err := os.Symlink(bin, binLink); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		write []string
		file  string
		cover string // the entry named in the error; "" for no error
	}{
		{"no write paths", nil, bin, ""},
		{"a sibling directory", []string{filepath.Join(dir, "other")}, bin, ""},
		{"a write path that does not exist", []string{filepath.Join(dir, "absent")}, bin, ""},
		{"the file's directory", []string{filepath.Join(dir, "bin")}, bin, filepath.Join(dir, "bin")},
		{"a directory further up", []string{dir}, bin, dir},
		{"the file itself", []string{bin}, bin, bin},
		{"the root directory", []string{"/"}, bin, "/"},
		{"a symbolic link to the file's directory", []string{link}, bin, link},
		{"the file named through a symbolic link", []string{filepath.Join(dir, "bin")}, binLink, filepath.Join(dir, "bin")},
		{"one of several write paths", []string{filepath.Join(dir, "other"), filepath.Join(dir, "bin")}, bin, filepath.Join(dir, "bin")},
	}
	if upper := strings.ToUpper(dir); upper != dir {
		if a, errA := os.Stat(upper); errA == nil {
			if b, errB := os.Stat(dir); errB == nil && os.SameFile(a, b) {
				// A case-insensitive file system, as macOS has by default.
				cases = append(cases, struct {
					name  string
					write []string
					file  string
					cover string
				}{"a write path that differs in case", []string{upper}, bin, upper})
			}
		}
	}
	for _, c := range cases {
		err := Policy{WritePaths: c.write}.CheckOutsideWritePaths(c.file)
		switch {
		case c.cover == "" && err != nil:
			t.Errorf("%s: %v, want no error", c.name, err)
		case c.cover != "" && (err == nil || !strings.Contains(err.Error(), "entry "+c.cover+" would let")):
			t.Errorf("%s: %v, want an error naming %s", c.name, err, c.cover)
		}
	}

	if err := (Policy{WritePaths: []string{dir}}).CheckOutsideWritePaths(filepath.Join(dir, "absent")); err == nil {
		t.Error("a file that does not exist was accepted under a write path that covers where it would be")
	}

}

// A file with a second hard link can be changed through that link, so a
// write path that holds one covers the file. A link anywhere else changes
// nothing: build tools make them (cargo links target/debug/<name> to its
// copy in deps), and a worker cannot make one itself.
func TestCheckOutsideWritePathsFindsHardLinks(t *testing.T) {
	dir, bin := writableFixture(t)
	other := filepath.Join(dir, "other")
	if err := os.Mkdir(filepath.Join(dir, "elsewhere"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(bin, filepath.Join(dir, "elsewhere", "hard")); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	check := func(write ...string) error {
		return Policy{WritePaths: write}.CheckOutsideWritePaths(bin)
	}
	if err := check(other); err != nil {
		t.Errorf("a second hard link outside every write path: %v, want no error", err)
	}
	if err := check(); err != nil {
		t.Errorf("a second hard link and no write paths: %v, want no error", err)
	}
	if err := check(filepath.Join(dir, "elsewhere")); err == nil || !strings.Contains(err.Error(), "through its hard link "+filepath.Join(dir, "elsewhere", "hard")) {
		t.Errorf("a write path holding the second hard link: %v, want an error naming the link", err)
	}

	// Several files are checked in one pass; the error names the linked one.
	single := filepath.Join(dir, "bin", "single")
	if err := os.WriteFile(single, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := Policy{WritePaths: []string{filepath.Join(dir, "elsewhere")}}.CheckOutsideWritePaths(single, bin)
	if err == nil || !strings.Contains(err.Error(), "change "+bin+", which") {
		t.Errorf("the second of two files has a hard link under a write path: %v, want an error naming %s", err, bin)
	}

	// A link deep under a write path, the path named through a symbolic link.
	deep := filepath.Join(other, "a", "b")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(bin, filepath.Join(deep, "hard")); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(other, alias); err != nil {
		t.Fatal(err)
	}
	for _, write := range []string{other, alias} {
		err := check(write)
		if err == nil || !strings.Contains(err.Error(), "entry "+write+" would let") || !strings.Contains(err.Error(), filepath.Join("a", "b", "hard")) {
			t.Errorf("write path %s with a hard link deep inside: %v, want an error naming the entry and the link", write, err)
		}
	}

	// A directory that cannot be read may hold a link: refused, not passed.
	if os.Geteuid() != 0 {
		if err := os.Chmod(deep, 0); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(deep, 0o700) }()
		if err := check(other); err == nil || !strings.Contains(err.Error(), deep) {
			t.Errorf("a write path with an unreadable directory: %v, want an error naming it", err)
		}
	}
}

// StartStage checks the stage binary as the root package and the Rust client
// do, and refuses a policy whose write paths cover the stage or this
// program, all before anything is started.
func TestStartStageRefusesAnUntrustworthyOrWritableStage(t *testing.T) {
	dir, bin := writableFixture(t)
	spec := StageSpec{Version: SpecVersion, Policy: Policy{ExecPaths: []string{"/usr/bin/true"}}, WorkerPath: "/usr/bin/true"}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		t.Fatal(err)
	}
	dirStage := filepath.Join(dir, "other")
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	everyone := filepath.Join(dir, "everyone")
	if err := os.WriteFile(everyone, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(everyone, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, stage string
		write       []string
		want        string
	}{
		{"a directory as the stage", dirStage, nil, "not a regular file"},
		{"a stage that is not executable", plain, nil, "not executable"},
		{"a world-writable stage", everyone, nil, "group- or world-writable"},
		{"write paths covering the stage", bin, []string{filepath.Join(dir, "bin")}, "would let the worker change " + bin},
		{"write paths covering this program", bin, []string{filepath.Dir(exe)}, "would let the worker change " + exe},
	} {
		s := spec
		s.Policy.WritePaths = c.write
		proc, err := StartStage(c.stage, nil, s)
		if err == nil {
			_ = proc.Close()
			t.Errorf("%s: started, want it refused (%s)", c.name, c.want)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want it to say %q", c.name, err, c.want)
		}
	}
}

// A program whose file was removed after it started, as an updater does when
// it installs the next version and deletes the old one. Nothing is there to
// rewrite, but a worker that can write where the file was can put one back,
// and the program's next start would run it. So the directories that are left
// above it are checked in its place. Failing instead, as this once did, kept
// such a host from starting any worker that has a write path.
func TestCheckOutsideWritePathsForAFileThatIsGone(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	versions := filepath.Join(base, "app", "versions")
	for _, d := range []string{versions, filepath.Join(base, "app", "other"), filepath.Join(base, "project")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(base, "project", "to-versions")
	if err := os.Symlink(versions, link); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(versions, "1.2", "bin", "app") // 1.2 was removed whole
	for _, c := range []struct {
		name  string
		write []string
		cover string // the entry the error must name; "" for no error
	}{
		{"a project directory elsewhere", []string{filepath.Join(base, "project")}, ""},
		{"a sibling of the directory that is left", []string{filepath.Join(base, "app", "other")}, ""},
		{"the removed directory itself, which grants nothing", []string{filepath.Join(versions, "1.2")}, ""},
		{"the directory that is left", []string{versions}, versions},
		{"a directory further up", []string{base}, base},
		{"a symbolic link to the directory that is left", []string{link}, link},
	} {
		err := Policy{WritePaths: c.write}.CheckOutsideWritePaths(gone)
		switch {
		case c.cover == "" && err != nil:
			t.Errorf("%s: %v, want no error", c.name, err)
		case c.cover != "" && (err == nil || !strings.Contains(err.Error(), "entry "+c.cover+" would let the worker put a file at "+gone)):
			t.Errorf("%s: %v, want an error naming %s and %s", c.name, err, c.cover, gone)
		}
	}

	// A symbolic link whose target is missing is not nothing: where it leads
	// cannot be examined, so the file cannot be shown to be out of reach.
	dangling := filepath.Join(base, "app", "current")
	if err := os.Symlink(filepath.Join(versions, "1.2"), dangling); err != nil {
		t.Fatal(err)
	}
	elsewhere := Policy{WritePaths: []string{filepath.Join(base, "project")}}
	for name, file := range map[string]string{
		"the file is a link to nothing":          dangling,
		"a directory above is a link to nothing": filepath.Join(dangling, "bin", "app"),
	} {
		if err := elsewhere.CheckOutsideWritePaths(file); err == nil {
			t.Errorf("%s: accepted, want an error", name)
		}
	}
}

// A binary is often reached through a symbolic link: a "current" directory
// that an updater points at the installed version, a name in a bin directory.
// The link decides which file runs. A worker that can replace a link on the
// way can point the name at a file of its own, and the next start runs that
// outside any sandbox, so each link followed to reach the file is checked as
// the file is. Checking only where the name leads today once passed a write
// path that held the link and not its target.
func TestCheckOutsideWritePathsCoversTheLinksThatLeadToAFile(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := func(names ...string) string {
		d := filepath.Join(append([]string{base}, names...)...)
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		return d
	}
	link := func(target, name string) string {
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
		return name
	}
	app, other := dir("opt", "app"), dir("other")
	stage := filepath.Join(app, "stage")
	if err := os.WriteFile(stage, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	toFile := link(stage, filepath.Join(dir("links"), "stage"))
	toDir := link(app, filepath.Join(dir("current"), "app"))
	relative := link(filepath.Join("..", "opt", "app", "stage"), filepath.Join(dir("rel"), "stage"))
	second := link(stage, filepath.Join(dir("b"), "second"))
	first := link(second, filepath.Join(dir("a"), "first"))
	for _, c := range []struct {
		name, file string
		write      []string
		refused    string // what the error must name; "" for no error
	}{
		{"a link to the file, write path elsewhere", toFile, []string{other}, ""},
		{"a link to the file, in a write path", toFile, []string{filepath.Join(base, "links")}, toFile},
		{"a link to the file's directory, in a write path", filepath.Join(toDir, "stage"), []string{filepath.Join(base, "current")}, toDir},
		{"a relative link, in a write path", relative, []string{filepath.Join(base, "rel")}, relative},
		{"a relative link, write path elsewhere", relative, []string{other}, ""},
		{"the first of two links, in a write path", first, []string{filepath.Join(base, "a")}, first},
		{"the second of two links, in a write path", first, []string{filepath.Join(base, "b")}, second},
		{"two links, write path elsewhere", first, []string{other}, ""},
		{"a write path above the link", toFile, []string{base}, base},
	} {
		err := Policy{WritePaths: c.write}.CheckOutsideWritePaths(c.file)
		switch {
		case c.refused == "" && err != nil:
			t.Errorf("%s: %v, want no error", c.name, err)
		case c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused)):
			t.Errorf("%s: %v, want an error naming %s", c.name, err, c.refused)
		}
	}
}

// An updater repoints a link on the way to the stage while workers are being
// started. The stage that is run must be one whose own place was checked
// against the policy: resolving the name once to choose the file and again to
// check it lets the link change in between, and a stage inside a write path
// then runs, outside any confinement.
func TestAStageSwitchedWhileItIsStartedIsNeverRunFromAWritePath(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh here")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside, inside, links := filepath.Join(base, "outside"), filepath.Join(base, "inside"), filepath.Join(base, "links")
	for _, d := range []string{outside, inside, links} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	good := filepath.Join(outside, "ntconfine-stage")
	bad := filepath.Join(inside, "ntconfine-stage")
	// The stage that may run reads its spec to the end, as a stage does.
	if err := os.WriteFile(good, []byte("#!/bin/sh\ncat <&4 >/dev/null\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The stage that must not run leaves a mark, named from its own path
	// ($0): no path is written into the script, where a space would split it.
	if err := os.WriteFile(bad, []byte("#!/bin/sh\n: > \"$0.ran\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(links, "ntconfine-stage")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	// The mark is beside whichever name the stage was run by: its own, or the
	// link's, were a launch to go through the link.
	ran := func() bool {
		for _, name := range []string{bad, link} {
			if _, err := os.Stat(name + ".ran"); err == nil {
				return true
			}
		}
		return false
	}
	spec := StageSpec{
		Version:    SpecVersion,
		Policy:     Policy{ExecPaths: []string{"/usr/bin/true"}, WritePaths: []string{inside}},
		WorkerPath: "/usr/bin/true",
	}

	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		next := link + ".next"
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			target := good
			if i%2 == 1 {
				target = bad
			}
			_ = os.Remove(next)
			if os.Symlink(target, next) == nil {
				_ = os.Rename(next, link)
			}
		}
	}()
	defer func() { close(stop); <-stopped }()

	var started, refused int
	for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
		proc, err := StartStage(link, nil, spec)
		if err != nil {
			refused++
		} else {
			started++
			// Until the stage has exited and closed its end.
			_, _ = io.Copy(io.Discard, proc.Conn)
			_ = proc.Close()
		}
		if ran() {
			t.Fatalf("StartStage ran the stage inside the write path %s (after %d starts, %d refusals)", inside, started, refused)
		}
	}
	if started == 0 || refused == 0 {
		t.Errorf("the link led to one stage throughout (%d starts, %d refusals): nothing was tried", started, refused)
	}
}
