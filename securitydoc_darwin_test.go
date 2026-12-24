// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import "strings"

// renderMacOSProfile renders the exact Seatbelt profile HelperPolicy emits for
// a fixed example policy. The example paths do not exist, so the output does
// not depend on the machine: HelperPolicy emits a path it cannot stat as a
// (literal ...) filter, and an existing directory as (subpath ...).
func renderMacOSProfile() *string {
	pol := Policy{
		ReadPaths:  []string{"/opt/ntconfine-example/input"},
		WritePaths: []string{"/opt/ntconfine-example/output"},
		ExecPaths:  []string{"/opt/ntconfine-example/worker"},
	}
	base := HelperPolicy(pol)
	pol.ProxySocket = "/opt/ntconfine-example/proxy.sock"
	added := strings.TrimPrefix(HelperPolicy(pol), base)
	pol.ProxySocket, pol.GPU = "", true
	gpu := strings.TrimPrefix(HelperPolicy(pol), base)
	pol.GPU, pol.Camera = false, true
	camera := strings.TrimPrefix(HelperPolicy(pol), base)
	pol.Camera, pol.Speaker = false, true
	speaker := strings.TrimPrefix(HelperPolicy(pol), base)
	return ptr("```scheme\n" + base + "```\n\nWith `Policy.ProxySocket` set to `/opt/ntconfine-example/proxy.sock`, exactly this is added after the last line:\n\n```scheme\n" + added + "```\n\nWith `Policy.GPU` set, exactly this is added after the last line:\n\n```scheme\n" + gpu + "```\n\nWith `Policy.Camera` set, the profile adds these rules. The OS checks camera authorization separately.\n\n```scheme\n" + camera + "```\n\nWith `Policy.Speaker` set, exactly this is added after the last line. It lets the worker play sound. Recording needs a permission that none of these rules gives.\n\n```scheme\n" + speaker + "```\n")
}
