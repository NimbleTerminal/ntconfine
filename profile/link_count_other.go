// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build !linux && !darwin

package profile

import "os"

func ambiguousLinks(os.FileInfo) bool { return true }
