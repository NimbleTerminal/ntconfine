// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package confine

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// mount is one line of /proc/self/mountinfo: the mount's ID, a filesystem,
// the directory of it that is mounted, and where. A filesystem can be mounted
// more than once, whole or in part (a bind mount, a volume and a subpath of
// it in a container), and a file in it then has a path under each.
type mount struct {
	id               int
	dev, root, point string
}

// mountTable reads the mounts this process sees.
func mountTable() ([]mount, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("ntconfine: read the mount table: %w", err)
	}
	return parseMounts(string(data)), nil
}

// parseMounts reads the table as the kernel writes it: the first field of a
// line is the mount's ID, the third the filesystem's device, the fourth the
// mounted directory within it, the fifth the mount point. The kernel puts
// one space between fields and writes a space, a tab, a newline and a
// backslash inside a name as escapes. Any other white space in a name (a
// no-break space, a carriage return) is the name's own, so only the space
// separates: splitting on white space of every kind would cut such a name
// short and give the mount another place.
func parseMounts(text string) []mount {
	var ms []mount
	for _, line := range strings.Split(text, "\n") {
		f := strings.SplitN(line, " ", 6)
		if len(f) < 6 {
			continue
		}
		id, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		ms = append(ms, mount{id: id, dev: f[2], root: unescapeMount(f[3]), point: unescapeMount(f[4])})
	}
	return ms
}

// unescapeMount undoes the octal escapes the kernel writes for a space, a
// tab, a newline and a backslash in a path.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// below reports whether path is dir or under it, and what follows dir.
func below(dir, path string) (rest string, ok bool) {
	switch {
	case dir == "/":
		return path, strings.HasPrefix(path, "/")
	case path == dir:
		return "", true
	case strings.HasPrefix(path, dir+"/"):
		return path[len(dir):], true
	}
	return "", false
}

// joinMount puts rest, as below returns it, after dir.
func joinMount(dir, rest string) string {
	switch {
	case dir == "/" && rest == "":
		return "/"
	case dir == "/":
		return rest
	}
	return dir + rest
}

// oPath is O_PATH, which the syscall package does not define for every
// architecture. It has this value on amd64 and arm64.
const oPath = 0x200000

// mountIDOf returns the ID of the mount that holds the file at path, a path
// without symbolic links whose file is info. The kernel is asked, through a
// descriptor that only names the file (O_PATH: nothing is opened, so a named
// pipe does not wait and a device is not touched). The mount table cannot
// say: it lists a mount that another has hidden like any other.
func mountIDOf(path string, info os.FileInfo) (int, error) {
	fd, err := syscall.Open(path, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("ntconfine: examine %s: %w", path, err)
	}
	defer func() { _ = syscall.Close(fd) }()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return 0, fmt.Errorf("ntconfine: examine %s: %w", path, err)
	}
	if was, ok := info.Sys().(*syscall.Stat_t); !ok || was.Dev != st.Dev || was.Ino != st.Ino {
		return 0, fmt.Errorf("ntconfine: %s changed while it was examined", path)
	}
	data, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if err != nil {
		return 0, fmt.Errorf("ntconfine: find the mount of %s: %w", path, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			if id, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return id, nil
			}
		}
	}
	return 0, fmt.Errorf("ntconfine: find the mount of %s: the kernel gave no mount ID", path)
}

// otherNames returns the other paths at which the mount table shows the file
// at path, which must have no symbolic link in it and be in the mount with
// that ID: one for each further mount of its filesystem that includes it.
// placed is false if the table does not show that mount above path, and the
// file's other names then cannot be read from it. It does not for a program
// in a chroot whose root directory is not a mount point: the mount is
// mounted above the root, and the table shows only what is below.
func otherNames(ms []mount, id int, path string) (names []string, placed bool) {
	var holds *mount
	for i := range ms {
		if ms[i].id == id {
			holds = &ms[i]
		}
	}
	if holds == nil {
		return nil, false
	}
	rest, ok := below(holds.point, path)
	if !ok {
		return nil, false
	}
	inFilesystem := joinMount(holds.root, rest)
	for _, m := range ms {
		if m.dev != holds.dev {
			continue
		}
		if r, ok := below(m.root, inFilesystem); ok {
			if name := joinMount(m.point, r); name != path {
				names = append(names, name)
			}
		}
	}
	return names, true
}

// mountedAgainAt returns the other paths at which the file at resolved, a
// path without symbolic links whose file is info, can be reached through
// another mount of its filesystem. Each is checked to be that file: a name
// the mount table gives can be covered by another mount. placed is false if
// the mount table does not show the file's mount, so that it cannot say.
func mountedAgainAt(resolved string, info os.FileInfo) (names []string, placed bool, err error) {
	id, err := mountIDOf(resolved, info)
	if err != nil {
		return nil, false, err
	}
	ms, err := mountTable()
	if err != nil {
		return nil, false, err
	}
	others, placed := otherNames(ms, id, resolved)
	for _, name := range others {
		if other, err := os.Stat(name); err == nil && os.SameFile(other, info) {
			names = append(names, name)
		}
	}
	return names, placed, nil
}

// mountPointsUnder returns the mount points below dir, a path without
// symbolic links.
func mountPointsUnder(dir string) ([]string, error) {
	ms, err := mountTable()
	if err != nil {
		return nil, err
	}
	var points []string
	for _, m := range ms {
		if _, ok := below(dir, m.point); ok && m.point != dir {
			points = append(points, m.point)
		}
	}
	return points, nil
}
