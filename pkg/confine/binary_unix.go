// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build darwin || linux

package confine

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ownHardLinked reports whether info is a file of this user's with more than
// one hard link.
func ownHardLinked(info os.FileInfo) bool {
	raw, ok := info.Sys().(*syscall.Stat_t)
	return ok && uint64(raw.Nlink) > 1 && raw.Uid == uint32(os.Geteuid())
}

// sameDevice reports whether a and b are on the same filesystem, the only
// place a hard link to either can be. Unknown counts as the same.
func sameDevice(a, b os.FileInfo) bool {
	x, okA := a.Sys().(*syscall.Stat_t)
	y, okB := b.Sys().(*syscall.Stat_t)
	return !okA || !okB || x.Dev == y.Dev
}

// verifyStageBinary refuses a stage binary that someone other than this user
// or root could have replaced or changed, as the root package's VerifyBinary
// and the Rust client do, and returns its path with symbolic links resolved.
// The stage runs before any confinement, so whoever can change it controls
// every worker.
func verifyStageBinary(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("ntconfine: resolve binary %s: %w", path, err)
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("ntconfine: stat binary %s: %w", resolved, err)
	}
	mode := st.Mode()
	switch {
	case !mode.IsRegular():
		return "", fmt.Errorf("ntconfine: binary %s is not a regular file", resolved)
	case mode.Perm()&0o111 == 0:
		return "", fmt.Errorf("ntconfine: binary %s is not executable (mode %04o)", resolved, mode.Perm())
	case mode.Perm()&0o022 != 0:
		return "", fmt.Errorf("ntconfine: binary %s is group- or world-writable (mode %04o)", resolved, mode.Perm())
	case mode&(os.ModeSetuid|os.ModeSetgid) != 0:
		return "", fmt.Errorf("ntconfine: binary %s has setuid/setgid bit set (mode %v)", resolved, mode)
	}
	if raw, ok := st.Sys().(*syscall.Stat_t); ok {
		if euid := os.Geteuid(); raw.Uid != uint32(euid) && raw.Uid != 0 {
			return "", fmt.Errorf("ntconfine: binary %s has untrusted owner uid %d (want %d or 0)", resolved, raw.Uid, euid)
		}
	}
	dir := filepath.Dir(resolved)
	dirSt, err := os.Stat(dir)
	if err != nil {
		return "", fmt.Errorf("ntconfine: stat parent directory %s: %w", dir, err)
	}
	if dirMode := dirSt.Mode(); dirMode.Perm()&0o002 != 0 && dirMode&os.ModeSticky == 0 {
		return "", fmt.Errorf("ntconfine: parent directory %s is world-writable without sticky bit (mode %04o)", dir, dirMode.Perm())
	}
	return resolved, nil
}
