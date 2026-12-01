// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package confine

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// The mount table as the kernel writes it: a volume mounted whole at /data,
// one of its directories mounted again at /opt/app, one of its files at
// /run/host, a name with a space in it, a mount that covers another, and a
// mount hidden by a later one over its parent.
const testMountInfo = "" +
	"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n" +
	"30 22 8:2 / /data rw,relatime shared:2 - ext4 /dev/sdb1 rw\n" +
	"31 22 8:2 /app/bin /opt/app rw,relatime shared:2 - ext4 /dev/sdb1 rw\n" +
	"32 22 8:2 /app/bin/host /run/host rw,relatime shared:2 - ext4 /dev/sdb1 rw\n" +
	"33 22 8:2 /my\\040files /mnt/my\\040files rw,relatime shared:2 - ext4 /dev/sdb1 rw\n" +
	"34 22 8:3 / /covered rw,relatime - ext4 /dev/sdc1 rw\n" +
	"35 22 8:4 /sub /covered rw,relatime - ext4 /dev/sdd1 rw\n" +
	"36 22 8:4 / /whole rw,relatime - ext4 /dev/sdd1 rw\n" +
	"40 22 8:5 / /mnt/a/b rw,relatime - tmpfs tmpfs rw\n" +
	"41 22 8:6 / /mnt/a rw,relatime - tmpfs tmpfs rw\n" +
	"42 22 8:6 / /srv/w/y rw,relatime - tmpfs tmpfs rw\n" +
	"50 22 8:7 /no\u00a0break /mnt/no\u00a0break rw,relatime - ext4 /dev/sde1 rw\n" +
	"51 22 8:7 / /vol rw,relatime - ext4 /dev/sde1 rw\n" +
	"52 22 8:8 / /mnt/form\ffeed\rreturn rw,relatime - ext4 /dev/sdf1 rw\n" +
	"53 22 8:8 /x /again rw,relatime - ext4 /dev/sdf1 rw\n"

// A file is reachable at every place its filesystem is mounted, whole or in
// part. otherNames gives those places, so that a write path covering any of
// them is found; the path of the binary itself names only one. Which mount
// holds the file is the kernel's to say, not the table's.
func TestOtherNamesFollowsTheMountTable(t *testing.T) {
	ms := parseMounts(testMountInfo)
	for _, c := range []struct {
		name  string
		mount int
		path  string
		want  []string
	}{
		{"a directory of the volume mounted again", 31, "/opt/app/host", []string{"/data/app/bin/host", "/run/host"}},
		{"the same file from the whole volume", 30, "/data/app/bin/host", []string{"/opt/app/host", "/run/host"}},
		{"a file mounted alone", 32, "/run/host", []string{"/data/app/bin/host", "/opt/app/host"}},
		{"a file of the volume that is mounted once", 30, "/data/other/file", nil},
		{"a name that only begins like the mounted directory", 30, "/data/app/binary", nil},
		{"a file on the root filesystem", 22, "/usr/bin/host", nil},
		{"a name with a space", 33, "/mnt/my files/x", []string{"/data/my files/x"}},
		{"under a mount that covers another", 35, "/covered/x", []string{"/whole/sub/x"}},
		{"in the mount over a hidden mount's parent", 41, "/mnt/a/b/host", []string{"/srv/w/y/b/host"}},
		// The kernel writes a space, a tab, a newline and a backslash as
		// escapes and separates fields with a space. Any other white space
		// in a name is part of the name.
		{"a mount point with a no-break space", 50, "/mnt/no\u00a0break/host", []string{"/vol/no\u00a0break/host"}},
		{"a mount point with a form feed and a carriage return", 52, "/mnt/form\ffeed\rreturn/x/host", []string{"/again/host"}},
	} {
		got, placed := otherNames(ms, c.mount, c.path)
		slices.Sort(got)
		if !placed || !slices.Equal(got, c.want) {
			t.Errorf("%s: otherNames(%d, %q) = %q, %v, want %q", c.name, c.mount, c.path, got, placed, c.want)
		}
	}
	for _, c := range []struct {
		name  string
		mount int
		path  string
	}{
		{"a mount the table does not list", 99, "/data/app/bin/host"},
		{"a mount the table has somewhere else", 36, "/data/app/bin/host"},
	} {
		if got, placed := otherNames(ms, c.mount, c.path); placed {
			t.Errorf("%s: otherNames(%d, %q) = %q, want it not placed", c.name, c.mount, c.path, got)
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

// A mount can be hidden: one filesystem mounted at a directory, then another
// mounted over that directory's parent. The mount table still lists the
// first, at a path that now names a directory of the second. A binary there
// is in the second filesystem, and that one's other mounts are where else it
// can be reached. Taking the mount with the longest mount point above the
// binary for its own chose the hidden one, and a write path over the second
// filesystem's other mount passed (Linux 7.0.14, 2026-11-29).
func TestCheckOutsideWritePathsIsNotMisledByAHiddenMount(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	parent, write := filepath.Join(base, "mnt", "a"), filepath.Join(base, "srv", "w")
	under, again := filepath.Join(parent, "b"), filepath.Join(write, "y")
	for _, d := range []string{under, again} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mount := func(source, target, fstype string, flags uintptr) {
		t.Helper()
		if err := syscall.Mount(source, target, fstype, flags, ""); err != nil {
			t.Skipf("cannot mount here (%v); run as root with CAP_SYS_ADMIN", err)
		}
		t.Cleanup(func() { _ = syscall.Unmount(target, 0) })
	}
	mount("tmpfs", under, "tmpfs", 0)  // soon hidden
	mount("tmpfs", parent, "tmpfs", 0) // over its parent: this one holds the binary
	if err := os.Mkdir(under, 0o755); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(under, "host")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := (Policy{WritePaths: []string{write}}).CheckOutsideWritePaths(binary); err != nil {
		t.Fatalf("before the binary's filesystem is mounted under the write path: %v, want no error", err)
	}
	mount(parent, again, "", syscall.MS_BIND)
	err = Policy{WritePaths: []string{write}}.CheckOutsideWritePaths(binary)
	if err == nil || !strings.Contains(err.Error(), "entry "+write+" would let the worker change "+binary) {
		t.Errorf("write path %s holds %s by another mount of its filesystem: %v, want it refused", write, binary, err)
	}
}

// The binary's own directory mounted again under a write path, the binary
// named by its first path. The mount table gives its other name, where the
// table shows the binary's mount; where it does not (see the next test), the
// write path is searched for the file itself.
func TestCheckOutsideWritePathsFindsTheBinarysDirectoryMountedUnderAWritePath(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin, write := filepath.Join(base, "volume", "bin"), filepath.Join(base, "write")
	below := filepath.Join(write, "a", "sub")
	for _, d := range []string{bin, below} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(bin, "host")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := (Policy{WritePaths: []string{write}}).CheckOutsideWritePaths(binary); err != nil {
		t.Fatalf("before the binary's directory is mounted under the write path: %v, want no error", err)
	}
	if err := syscall.Mount(bin, below, "", syscall.MS_BIND, ""); err != nil {
		t.Skipf("cannot mount here (%v); run as root with CAP_SYS_ADMIN", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(below, 0) })
	err = Policy{WritePaths: []string{write}}.CheckOutsideWritePaths(binary)
	want := "entry " + write + " would let the worker change " + binary + ", which runs outside the sandbox and is also mounted at " + filepath.Join(below, "host")
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("the binary's directory mounted under the write path: %v, want it to say %q", err, want)
	}
}

// insideChrootEnv marks the tests run again inside a chroot by the test
// below.
const insideChrootEnv = "NTCONFINE_TEST_INSIDE_CHROOT"

// A program in a chroot whose root directory is not a mount point: the mount
// that holds its files is mounted above its root, and the mount table, which
// shows only what is below the root, leaves it out. The checks must give the
// same answers there. This runs every test of them again inside such a
// chroot, the ones that mount included.
func TestWritePathChecksHoldWhereTheMountTableLacksTheBinarysMount(t *testing.T) {
	if os.Getenv(insideChrootEnv) != "" {
		t.Skip("this is the run inside the chroot")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"bin", "proc", "tmp"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "bin", "tests"), program, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("proc", filepath.Join(root, "proc"), "proc", 0, ""); err != nil {
		t.Skipf("cannot mount here (%v); run as root with CAP_SYS_ADMIN", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(filepath.Join(root, "proc"), 0) })
	cmd := exec.Command("/bin/tests", "-test.count=1", "-test.v", "-test.run", "^(TestCheckOutsideWritePaths|TestInsideTheChroot)")
	cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: root}
	cmd.Dir = "/"
	cmd.Env = []string{insideChrootEnv + "=1", "TMPDIR=/tmp"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the checks inside a chroot: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "--- SKIP") || strings.Count(string(out), "--- PASS") < 7 {
		t.Errorf("not every check ran inside the chroot:\n%s", out)
	}
}

// Inside the chroot of the test above, the mount table must not show the
// mount that holds this program: otherwise that test tests nothing.
func TestInsideTheChrootTheMountTableLacksTheBinarysMount(t *testing.T) {
	if os.Getenv(insideChrootEnv) == "" {
		t.Skip("runs only inside the chroot of TestWritePathChecksHoldWhereTheMountTableLacksTheBinarysMount")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}
	id, err := mountIDOf(exe, info)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := mountTable()
	if err != nil {
		t.Fatal(err)
	}
	if names, placed := otherNames(ms, id, exe); placed {
		t.Fatalf("the mount table shows mount %d, which holds %s (other names %q)", id, exe, names)
	}
}
