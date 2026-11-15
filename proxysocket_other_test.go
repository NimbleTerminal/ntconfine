// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build !unix

package ntconfine

const proxySocketMarker = "nt-helper-proxysocket"

// There is no proxy socket support, and so no worker for it, off Unix.
func proxySocketWorker([]string) {}

const truncateMarker = "nt-helper-truncate"

func truncateWorker([]string) {}
