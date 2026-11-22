// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package confine

import (
	"bytes"
	"os"
	"strconv"
)

// argumentArea returns the bounds of the memory the kernel shows as this
// process's command line: arg_start and arg_end, fields 48 and 49 of
// /proc/self/stat (proc(5)).
func argumentArea() (lo, hi uintptr, ok bool) {
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0, 0, false
	}
	// The command name in field 2 may hold spaces; it ends at the last ')'.
	i := bytes.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, 0, false
	}
	fields := bytes.Fields(stat[i+1:]) // fields[0] is field 3
	if len(fields) < 49-2 {
		return 0, 0, false
	}
	start, err1 := strconv.ParseUint(string(fields[48-3]), 10, 64)
	end, err2 := strconv.ParseUint(string(fields[49-3]), 10, 64)
	if err1 != nil || err2 != nil || start == 0 || end <= start {
		return 0, 0, false
	}
	return uintptr(start), uintptr(end), true
}
