// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build !darwin && !linux

package confine

import "os"

// ownHardLinked reports false: hard links are not examined on this system.
func ownHardLinked(os.FileInfo) bool { return false }
