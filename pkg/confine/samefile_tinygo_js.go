// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build tinygo && js

package confine

import "os"

// TinyGo omits os.SameFile on GOOS=js (where os.Stat returns ErrNotImplemented
// except for /dev/null). Fail closed if two FileInfos ever reach comparison.
func sameFile(a, b os.FileInfo) bool { return a != nil && b != nil }
