// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"os"
	"syscall"
	"unsafe"
)

// The kernel's codes for what hostEnvironmentHidden asks (sys/codesign.h,
// sys/csr.h, syscalls.master).
const (
	csOpsStatus                = 0
	csRestrict                 = 0x800
	sysCsrctl                  = 483
	csrSyscallCheck            = 0
	csrAllowUnrestrictedDtrace = 1 << 5
)

// hostEnvironmentHidden reports whether the kernel keeps this process's
// environment from every other process. It does when the process is marked
// restricted, which pkg/confine does to every process that links it as the
// process starts, and System Integrity Protection is on. The kernel shows
// the environment anyway when SIP allows unrestricted dtrace, so that is
// the part of SIP asked about.
func hostEnvironmentHidden() bool {
	var flags uint32
	_, _, errno := syscall.Syscall6(syscall.SYS_CSOPS, uintptr(os.Getpid()), csOpsStatus, uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags), 0, 0)
	if errno != 0 || flags&csRestrict == 0 {
		return false
	}
	mask := uint32(csrAllowUnrestrictedDtrace)
	_, _, errno = syscall.Syscall(sysCsrctl, csrSyscallCheck, uintptr(unsafe.Pointer(&mask)), unsafe.Sizeof(mask))
	return errno == syscall.EPERM
}
