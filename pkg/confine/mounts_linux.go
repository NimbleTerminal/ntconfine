// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package confine

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// mount is one line of /proc/self/mountinfo: a filesystem, the directory of
// it that is mounted, and where. A filesystem can be mounted more than once,
// whole or in part (a bind mount, a volume and a subpath of it in a
// container), and a file in it then has a path under each.
type mount struct{ dev, root, point string }

// mountTable reads the mounts this process sees.
func mountTable() ([]mount, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("ntconfine: read the mount table: %w", err)
	}
	return parseMounts(string(data)), nil
}

// parseMounts reads the table as the kernel writes it: the third field of a
// line is the filesystem's device, the fourth the mounted directory within
// it, the fifth the mount point.
func parseMounts(text string) []mount {
	var ms []mount
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Fields(line); len(f) >= 5 {
			ms = append(ms, mount{dev: f[2], root: unescapeMount(f[3]), point: unescapeMount(f[4])})
		}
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

// otherNames returns the other paths at which the mount table shows the file
// at path, which must have no symbolic link in it: one for each further
// mount of its filesystem that includes it.
func otherNames(ms []mount, path string) []string {
	// The mount that holds path is the one with the longest mount point
	// above it and, of two at one point, the later, which covers the other.
	var holds *mount
	var rest string
	for i := range ms {
		if r, ok := below(ms[i].point, path); ok && (holds == nil || len(ms[i].point) >= len(holds.point)) {
			holds, rest = &ms[i], r
		}
	}
	if holds == nil {
		return nil
	}
	inFilesystem := joinMount(holds.root, rest)
	var names []string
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
	return names
}

// mountedAgainAt returns the other paths at which the file at resolved, a
// path without symbolic links whose file is info, can be reached through
// another mount of its filesystem. Each is checked to be that file: a name
// the mount table gives can be covered by another mount.
func mountedAgainAt(resolved string, info os.FileInfo) ([]string, error) {
	ms, err := mountTable()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, name := range otherNames(ms, resolved) {
		if other, err := os.Stat(name); err == nil && os.SameFile(other, info) {
			names = append(names, name)
		}
	}
	return names, nil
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
