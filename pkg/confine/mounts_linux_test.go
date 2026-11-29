// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package confine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// The mount table as the kernel writes it: a volume mounted whole at /data,
// one of its directories mounted again at /opt/app, one of its files at
// /run/host, a name with a space in it, and a mount that covers another.
const testMountInfo = `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
30 22 8:2 / /data rw,relatime shared:2 - ext4 /dev/sdb1 rw
31 22 8:2 /app/bin /opt/app rw,relatime shared:2 - ext4 /dev/sdb1 rw
32 22 8:2 /app/bin/host /run/host rw,relatime shared:2 - ext4 /dev/sdb1 rw
33 22 8:2 /my\040files /mnt/my\040files rw,relatime shared:2 - ext4 /dev/sdb1 rw
34 22 8:3 / /covered rw,relatime - ext4 /dev/sdc1 rw
35 22 8:4 /sub /covered rw,relatime - ext4 /dev/sdd1 rw
36 22 8:4 / /whole rw,relatime - ext4 /dev/sdd1 rw
`

// A file is reachable at every place its filesystem is mounted, whole or in
// part. otherNames gives those places, so that a write path covering any of
// them is found; the path of the binary itself names only one.
func TestOtherNamesFollowsTheMountTable(t *testing.T) {
	ms := parseMounts(testMountInfo)
	for _, c := range []struct {
		name, path string
		want       []string
	}{
		{"a directory of the volume mounted again", "/opt/app/host", []string{"/data/app/bin/host", "/run/host"}},
		{"the same file from the whole volume", "/data/app/bin/host", []string{"/opt/app/host", "/run/host"}},
		{"a file mounted alone", "/run/host", []string{"/data/app/bin/host", "/opt/app/host"}},
		{"a file of the volume that is mounted once", "/data/other/file", nil},
		{"a name that only begins like the mounted directory", "/data/app/binary", nil},
		{"a file on the root filesystem", "/usr/bin/host", nil},
		{"a name with a space", "/mnt/my files/x", []string{"/data/my files/x"}},
		{"under a mount that covers another, the later one counts", "/covered/x", []string{"/whole/sub/x"}},
	} {
		got := otherNames(ms, c.path)
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: otherNames(%q) = %q, want %q", c.name, c.path, got, c.want)
		}
	}
}

// A volume that holds the binary, mounted a second time so that it is also
// under a write path: the worker could rewrite the binary by its other name,
// though no directory above the binary's own path is a write path. This once
// passed, and a worker changed the binary (Linux 7.0.14, 2026-11-27).
func TestCheckOutsideWritePathsFollowsASecondMount(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	volume, data, opt := filepath.Join(base, "volume"), filepath.Join(base, "data"), filepath.Join(base, "opt")
	for _, d := range []string{filepath.Join(volume, "app", "bin"), data, opt} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(volume, "app", "bin", "host"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The whole volume at data, and the directory of the binary at opt.
	for from, to := range map[string]string{volume: data, filepath.Join(volume, "app", "bin"): opt} {
		if err := syscall.Mount(from, to, "", syscall.MS_BIND, ""); err != nil {
			t.Skipf("cannot mount here (%v); run as root with CAP_SYS_ADMIN", err)
		}
		defer func() { _ = syscall.Unmount(to, 0) }()
	}
	binary := filepath.Join(opt, "host")
	err = Policy{WritePaths: []string{data}}.CheckOutsideWritePaths(binary)
	if err == nil || !strings.Contains(err.Error(), "entry "+data+" would let the worker change "+binary) {
		t.Errorf("write path %s holds %s by another mount: %v, want it refused", data, binary, err)
	}
	if err := (Policy{WritePaths: []string{filepath.Join(data, "elsewhere")}}).CheckOutsideWritePaths(binary); err != nil {
		t.Errorf("a write path that does not hold the binary: %v, want no error", err)
	}
}

// A second hard link to the binary on a filesystem that is mounted under a
// write path on another filesystem: the search of the write path stops at
// directories of other filesystems, so the mounts below it are searched too.
func TestCheckOutsideWritePathsFindsAHardLinkOnAMountBelow(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	volume, write := filepath.Join(base, "volume"), filepath.Join(base, "write")
	for _, d := range []string{volume, filepath.Join(write, "a", "sub")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mount("tmpfs", volume, "tmpfs", 0, ""); err != nil {
		t.Skipf("cannot mount here (%v); run as root with CAP_SYS_ADMIN", err)
	}
	defer func() { _ = syscall.Unmount(volume, 0) }()
	for _, d := range []string{"bin", "links"} {
		if err := os.Mkdir(filepath.Join(volume, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(volume, "bin", "host")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(binary, filepath.Join(volume, "links", "hard")); err != nil {
		t.Fatal(err)
	}
	if err := (Policy{WritePaths: []string{write}}).CheckOutsideWritePaths(binary); err != nil {
		t.Fatalf("before the link's directory is mounted under the write path: %v, want no error", err)
	}
	below := filepath.Join(write, "a", "sub")
	if err := syscall.Mount(filepath.Join(volume, "links"), below, "", syscall.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Unmount(below, 0) }()
	err = Policy{WritePaths: []string{write}}.CheckOutsideWritePaths(binary)
	if err == nil || !strings.Contains(err.Error(), "through its hard link "+filepath.Join(below, "hard")) {
		t.Errorf("the link's directory mounted under the write path: %v, want it refused, naming the link", err)
	}
}
