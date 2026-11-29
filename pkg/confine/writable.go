// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package confine

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// CheckOutsideWritePaths returns an error if a worker under p could change
// any of files, and nil if none can be changed through p.WritePaths.
//
// Why: some binaries run outside the sandbox, the stage and the host itself
// among them. A worker allowed to rewrite one of them would have its code run
// unconfined the next time that binary starts. Every client of this package
// checks the stage and the host's own executable before it starts a worker,
// and the stage checks itself, so a policy like that is refused rather than
// run.
//
// A file counts as changeable when it, or any directory above it, is a
// WritePaths entry. Files are compared, not names, as Landlock compares them,
// so a symbolic link, a bind mount, a macOS firmlink or a name in another
// case does not hide a match. On Linux a filesystem can be mounted in more
// than one place, whole or in part, and a file in it then has a path under
// each: every such path is checked, from the mount table. A WritePaths entry
// that does not exist yet is ignored: no existing file can be under it. A
// file that cannot be examined is an error.
//
// A file with more than one hard link can also be changed through another of
// its links. For a file owned by this user that has one, every WritePaths
// entry on the file's filesystem is searched for it, which reads each
// directory under that entry, and a directory that cannot be read is an
// error. A link outside every write path is no risk: a worker cannot write
// there, and cannot link a file from outside its write paths into them.
// Build tools leave such links (cargo links target/debug/<name> to its copy
// under deps).
func (p Policy) CheckOutsideWritePaths(files ...string) error {
	type examined struct {
		path string
		info os.FileInfo
	}
	var entries []examined
	for _, w := range p.WritePaths {
		info, err := os.Stat(w)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("ntconfine: examine write path %s: %w", w, err)
		}
		entries = append(entries, examined{w, info})
	}
	if len(entries) == 0 {
		return nil
	}
	var linked []examined // the files that have another hard link somewhere
	for _, file := range files {
		resolved, err := filepath.EvalSymlinks(file)
		if err != nil {
			return fmt.Errorf("ntconfine: resolve %s: %w", file, err)
		}
		info, err := os.Stat(resolved)
		if err != nil {
			return fmt.Errorf("ntconfine: examine %s: %w", resolved, err)
		}
		// The file's own path, and any other the mount table gives it.
		again, err := mountedAgainAt(resolved, info)
		if err != nil {
			return err
		}
		for _, name := range append([]string{resolved}, again...) {
			for dir := name; ; {
				di, err := os.Stat(dir)
				if err != nil {
					return fmt.Errorf("ntconfine: examine %s: %w", dir, err)
				}
				for _, e := range entries {
					if !os.SameFile(di, e.info) {
						continue
					}
					if name != resolved {
						return fmt.Errorf("ntconfine: WritePaths entry %s would let the worker change %s, which runs outside the sandbox and is also mounted at %s", e.path, resolved, name)
					}
					return fmt.Errorf("ntconfine: WritePaths entry %s would let the worker change %s, which runs outside the sandbox", e.path, resolved)
				}
				parent := filepath.Dir(dir)
				if parent == dir {
					break
				}
				dir = parent
			}
		}
		if ownHardLinked(info) {
			linked = append(linked, examined{resolved, info})
		}
	}
	if len(linked) == 0 {
		return nil
	}
	infos := make([]os.FileInfo, len(linked))
	for i, l := range linked {
		infos[i] = l.info
	}
	for _, e := range entries {
		// The entry, and the mounts below it: the search does not enter a
		// directory of another filesystem, and a mount of the file's own
		// may lie beyond one.
		roots := []string{e.path}
		if resolved, err := filepath.EvalSymlinks(e.path); err == nil {
			points, err := mountPointsUnder(resolved)
			if err != nil {
				return err
			}
			roots = append(roots, points...)
		}
		for _, root := range roots {
			link, which, err := hardLinkUnder(root, infos)
			if err != nil {
				return fmt.Errorf("ntconfine: %s runs outside the sandbox and has more than one hard link, and WritePaths entry %s could not be searched for another: %w", linked[0].path, e.path, err)
			}
			if link != "" {
				return fmt.Errorf("ntconfine: WritePaths entry %s would let the worker change %s, which runs outside the sandbox, through its hard link %s", e.path, linked[which].path, link)
			}
		}
	}
	return nil
}

// hardLinkUnder looks under root for a hard link to any of targets. It
// returns the link's path and the index of its target, or "" if there is
// none. A link is on its file's own filesystem, so a directory on another is
// not entered. A directory that cannot be read is an error, since it cannot
// be shown to hold no link; a name that goes away while it is examined is
// not.
func hardLinkUnder(root string, targets []os.FileInfo) (link string, which int, err error) {
	gone := func(err error) bool { return errors.Is(err, fs.ErrNotExist) }
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		if gone(err) {
			return "", 0, nil
		}
		return "", 0, err
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if gone(err) {
				return nil
			}
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			if gone(err) {
				return nil
			}
			return err
		}
		for i, target := range targets {
			switch {
			case d.IsDir():
				if sameDevice(info, target) {
					return nil
				}
			case os.SameFile(info, target):
				link, which = path, i
				return fs.SkipAll
			}
		}
		if d.IsDir() {
			return fs.SkipDir
		}
		return nil
	})
	return link, which, err
}
