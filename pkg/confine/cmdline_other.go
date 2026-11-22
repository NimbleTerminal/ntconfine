// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build !darwin && !linux

package confine

// argumentArea reports that HideCommandLine does not know where this system
// keeps a process's command line.
func argumentArea() (lo, hi uintptr, ok bool) { return 0, 0, false }
