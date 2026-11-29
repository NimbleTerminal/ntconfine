// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build darwin || linux

package confine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		t.Error("a file that does not exist was accepted; it cannot be examined, so it must be an error")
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
