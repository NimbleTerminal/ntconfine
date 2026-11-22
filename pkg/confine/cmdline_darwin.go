// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package confine

import (
	"syscall"
	"unsafe"
)

// The kern.usrstack64 and kern.argmax sysctls (sys/sysctl.h).
const (
	ctlKern        = 1
	kernArgMax     = 8
	kernUsrStack64 = 59
)

// argumentArea returns the bounds of the memory the kernel shows as this
// process's command line. The kernel places the arguments at the top of the
// main thread's stack, within the argument size limit below it.
func argumentArea() (lo, hi uintptr, ok bool) {
	var top uint64
	var argMax int32
	if !sysctlValue(unsafe.Pointer(&top), unsafe.Sizeof(top), ctlKern, kernUsrStack64) ||
		!sysctlValue(unsafe.Pointer(&argMax), unsafe.Sizeof(argMax), ctlKern, kernArgMax) ||
		argMax <= 0 || uint64(argMax) > top {
		return 0, 0, false
	}
	return uintptr(top - uint64(argMax)), uintptr(top), true
}

// sysctlValue reads the fixed-size sysctl named by mib into the size bytes at
// p, and reports whether it filled them exactly.
func sysctlValue(p unsafe.Pointer, size uintptr, mib ...int32) bool {
	n := size
	_, _, errno := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)), uintptr(p), uintptr(unsafe.Pointer(&n)), 0, 0)
	return errno == 0 && n == size
}
