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
// case does not hide a match. A file with more than one hard link can be
// changed through a link anywhere, which cannot be checked, so a file owned
// by this user with more than one link is refused while any write path
// exists. A WritePaths entry that does not exist yet is ignored: no existing
// file can be under it. A file that cannot be examined is an error.
func (p Policy) CheckOutsideWritePaths(files ...string) error {
	type writable struct {
		path string
		info os.FileInfo
	}
	var entries []writable
	for _, w := range p.WritePaths {
		info, err := os.Stat(w)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("ntconfine: examine write path %s: %w", w, err)
		}
		entries = append(entries, writable{w, info})
	}
	if len(entries) == 0 {
		return nil
	}
	for _, file := range files {
		resolved, err := filepath.EvalSymlinks(file)
		if err != nil {
			return fmt.Errorf("ntconfine: resolve %s: %w", file, err)
		}
		info, err := os.Stat(resolved)
		if err != nil {
			return fmt.Errorf("ntconfine: examine %s: %w", resolved, err)
		}
		if ownHardLinked(info) {
			return fmt.Errorf("ntconfine: %s runs outside the sandbox and has more than one hard link, so a worker may be able to change it through another; give it a single link", resolved)
		}
		for dir := resolved; ; {
			di, err := os.Stat(dir)
			if err != nil {
				return fmt.Errorf("ntconfine: examine %s: %w", dir, err)
			}
			for _, e := range entries {
				if os.SameFile(di, e.info) {
					return fmt.Errorf("ntconfine: WritePaths entry %s would let the worker change %s, which runs outside the sandbox", e.path, resolved)
				}
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return nil
}
