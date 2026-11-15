// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build unix && !linux

package ntconfine

import "testing"

// platformSocketEscapes has nothing to add off Linux.
func platformSocketEscapes(string) map[string]error { return nil }

// startAbstractGreeter does nothing off Linux, which has no abstract sockets.
func startAbstractGreeter(*testing.T) string { return "" }
