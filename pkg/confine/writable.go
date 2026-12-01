// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package confine

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
// A file is given as the path it is started by, and that path may lead
// through symbolic links: a "current" directory an updater repoints, a name
// in a bin directory. A worker that can replace one of them can make the path
// name a file of its own, so each link followed to reach the file is checked
// too: the directory that holds it, and every directory above that. Give the
// path as configured, not one that has been resolved already.
//
// A caller that resolves the path itself, to run the file, gives what it
// resolved to as well, and runs that. A link on the way can be repointed
// between two looks at the name (an updater moving "current" to the next
// release), and the path that is run must be one this check was given.
//
// A file that is not there, such as the executable of a program whose file
// was removed after it started, has nothing to change. A worker that can
// write where it was can put a file there, which the program's next start
// would run, so the deepest directory that is left above it is checked in its
// place.
//
// A file with more than one hard link can also be changed through another of
// its links. For a file owned by this user that has one, every WritePaths
// entry on the file's filesystem is searched for it, which reads each
// directory under that entry, and a directory that cannot be read is an
// error. A link outside every write path is no risk: a worker cannot write
// there, and cannot link a file from outside its write paths into them.
// Build tools leave such links (cargo links target/debug/<name> to its copy
// under deps).
//
// The same search is made for a file whose mount the mount table does not
// show, since the table then cannot give its other paths: a program in a
// chroot whose root directory is not a mount point is such a file.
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
	// The files to search the write paths for: those that have another hard
	// link somewhere, and those whose other paths the mount table cannot give.
	type sought struct {
		examined
		harm       string // what the worker could do: "change <file>", "put a file at <file>"
		hardLinked bool
	}
	var search []sought
	// check refuses if a write path covers resolved, a path without symbolic
	// links, by any of its names. harm says what the worker could then do.
	// What the mount table cannot settle is left for the search below.
	check := func(resolved, harm string, hardLinkable bool) error {
		info, err := os.Stat(resolved)
		if err != nil {
			return fmt.Errorf("ntconfine: examine %s: %w", resolved, err)
		}
		// The path itself, and any other the mount table gives it.
		again, placed, err := mountedAgainAt(resolved, info)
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
						return fmt.Errorf("ntconfine: WritePaths entry %s would let the worker %s, which runs outside the sandbox and is also mounted at %s", e.path, harm, name)
					}
					return fmt.Errorf("ntconfine: WritePaths entry %s would let the worker %s, which runs outside the sandbox", e.path, harm)
				}
				parent := filepath.Dir(dir)
				if parent == dir {
					break
				}
				dir = parent
			}
		}
		if hardLinked := hardLinkable && ownHardLinked(info); hardLinked || !placed {
			search = append(search, sought{examined{resolved, info}, harm, hardLinked})
		}
		return nil
	}
	for _, file := range files {
		resolved, existing, gone, err := resolveOrDirectoryLeft(file)
		if err != nil {
			return fmt.Errorf("ntconfine: resolve %s: %w", file, err)
		}
		harm := "change " + resolved
		if gone {
			harm = "put a file at " + file
		}
		if err := check(resolved, harm, !gone); err != nil {
			return err
		}
		// Each symbolic link on the way: whoever can replace it decides
		// what the path names.
		links, err := linksFollowed(existing)
		if err != nil {
			return fmt.Errorf("ntconfine: resolve %s: %w", file, err)
		}
		for _, link := range links {
			if err := check(filepath.Dir(link), "replace the symbolic link "+link+" on the way to "+file, false); err != nil {
				return err
			}
		}
	}
	if len(search) == 0 {
		return nil
	}
	infos := make([]os.FileInfo, len(search))
	for i, f := range search {
		infos[i] = f.info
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
				if f := search[0]; !f.hardLinked {
					return fmt.Errorf("ntconfine: %s runs outside the sandbox and the mount table does not show its mount, and WritePaths entry %s could not be searched for it: %w", f.path, e.path, err)
				}
				return fmt.Errorf("ntconfine: %s runs outside the sandbox and has more than one hard link, and WritePaths entry %s could not be searched for another: %w", search[0].path, e.path, err)
			}
			if f := search[which]; link != "" && !f.hardLinked {
				return fmt.Errorf("ntconfine: WritePaths entry %s would let the worker %s, which runs outside the sandbox and is also mounted at %s", e.path, f.harm, link)
			}
			if link != "" {
				return fmt.Errorf("ntconfine: WritePaths entry %s would let the worker %s, which runs outside the sandbox, through its hard link %s", e.path, search[which].harm, link)
			}
		}
	}
	return nil
}

// resolveOrDirectoryLeft resolves the symbolic links in file. If nothing is
// at file, it returns instead the deepest directory above it that exists,
// resolved, and gone as true. existing is the path that was resolved: file,
// or that directory as file names it. A symbolic link whose target is missing
// is not "nothing": where it leads cannot be examined, and that is an error.
func resolveOrDirectoryLeft(file string) (resolved, existing string, gone bool, err error) {
	resolved, err = filepath.EvalSymlinks(file)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return resolved, file, false, err
	}
	for name := file; ; {
		if _, lerr := os.Lstat(name); lerr == nil {
			if name == file {
				return "", "", false, err // a link to nothing
			}
			resolved, err = filepath.EvalSymlinks(name)
			return resolved, name, true, err
		} else if !errors.Is(lerr, fs.ErrNotExist) {
			return "", "", false, lerr
		}
		parent := filepath.Dir(name)
		if parent == name {
			return "", "", false, err
		}
		name = parent
	}
}

// linksFollowed returns the symbolic links followed in resolving path, which
// must exist: each as the directory that holds it, itself free of links,
// joined with the link's name. A link's target can lead through further
// links; those are followed and returned too.
func linksFollowed(path string) ([]string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	const separator = string(filepath.Separator)
	root := filepath.VolumeName(path) + separator
	split := func(p string) []string {
		return strings.Split(strings.TrimPrefix(p, filepath.VolumeName(p)), separator)
	}
	var links []string
	resolved, pending := root, split(path)
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, part)
		info, err := os.Lstat(next)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			resolved = next
			continue
		}
		if links = append(links, next); len(links) > 255 {
			return nil, fmt.Errorf("too many symbolic links in %s", path)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return nil, err
		}
		if filepath.IsAbs(target) {
			resolved = filepath.VolumeName(target) + separator
		}
		pending = append(split(target), pending...)
	}
	return links, nil
}

// hardLinkUnder looks under root for another name of any of targets: a hard
// link, or the file itself in another mount of its filesystem. It returns
// that path and the index of its target, or "" if there is none. Either is
// on the file's own filesystem, so a directory on another is not entered. A
// directory that cannot be read is an error, since it cannot be shown to
// hold none; a name that goes away while it is examined is not.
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
			if os.SameFile(info, target) {
				link, which = path, i
				return fs.SkipAll
			}
		}
		if d.IsDir() && !slices.ContainsFunc(targets, func(target os.FileInfo) bool { return sameDevice(info, target) }) {
			return fs.SkipDir
		}
		return nil
	})
	return link, which, err
}
