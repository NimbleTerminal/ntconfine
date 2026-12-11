// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build linux || darwin

package profile

import (
	"os"
	"syscall"
)

// A non-directory with multiple names may also be inside an inaccessible
// protected tree. The grant inventory cannot prove all its names are safe.
func ambiguousLinks(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return !ok || (!info.IsDir() && stat.Nlink > 1)
}
