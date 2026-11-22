// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package confine

import (
	"os"
	"syscall"
)

// csOpsMarkRestrict is the csops operation that marks the calling process
// restricted (CS_OPS_MARKRESTRICT in the kernel's sys/codesign.h).
const csOpsMarkRestrict = 8

// macOS gives every process the command line and environment of every other
// process of its user, through the kern.procargs2 sysctl, and no sandbox
// profile refuses it: a confined worker could read everything its host was
// started with. The kernel leaves the environment out when the process
// asked about is marked restricted, as Apple's own programs are, and System
// Integrity Protection is on. So a process that links this package marks
// itself as it starts, before it can start a worker: hosts, the stage, and
// Go workers alike.
//
// The mark lasts until the process exits and cannot be taken back. A program
// the process runs does not inherit it. It also keeps dtrace from attaching
// to the process. The command line stays readable.
func init() {
	_, _, _ = syscall.Syscall6(syscall.SYS_CSOPS, uintptr(os.Getpid()), csOpsMarkRestrict, 0, 0, 0, 0)
}
