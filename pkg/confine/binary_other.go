// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build !darwin && !linux

package confine

import "os"

// ownHardLinked reports false: hard links are not examined on this system.
func ownHardLinked(os.FileInfo) bool { return false }

// sameDevice reports true: filesystems are not told apart on this system.
func sameDevice(os.FileInfo, os.FileInfo) bool { return true }
