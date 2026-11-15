// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build unix && !linux

package ntconfine

// platformMetadataEscapes has nothing to add off Linux.
func platformMetadataEscapes(string, string) map[string]error { return nil }
