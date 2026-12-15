// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build !tinygo || !js

package confine

import "os"

func sameFile(a, b os.FileInfo) bool { return os.SameFile(a, b) }
