// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build !linux

package confine

import "os"

// mountedAgainAt reports none: only Linux mounts a filesystem, or part of
// one, in more than one place. (A macOS volume is mounted once; its other
// names are the same directories and are found by comparing files.)
func mountedAgainAt(string, os.FileInfo) (names []string, placed bool, err error) {
	return nil, true, nil
}

// mountPointsUnder reports none, for the same reason.
func mountPointsUnder(string) ([]string, error) { return nil, nil }
