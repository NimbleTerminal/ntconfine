// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package confine

import (
	"os"
	"strings"
	"sync"
	"unsafe"
)

// startArgs is os.Args as the Go runtime set it. Its strings are not copies:
// they point into the memory the kernel reads this process's command line
// from.
var startArgs = os.Args

var (
	hideOnce   sync.Once
	hideResult bool
)

// HideCommandLine keeps the arguments this process was started with from
// every other process, confined workers among them. It returns whether they
// are hidden.
//
// Why: on macOS the kernel gives any process the command line of every other
// process of its user (the kern.procargs2 sysctl), and no sandbox profile can
// refuse it. A confined worker can therefore read any password, token or key
// its host was given as an argument. On Linux any process can read another's
// /proc/PID/cmdline; a confined worker can only if its policy makes /proc
// readable. (The environment is a different matter: see
// Support.HostEnvironmentHidden.)
//
// What it does: the kernel does not keep a copy of the arguments. It reads
// them from the process's own memory each time it is asked, so a process can
// change what others see. HideCommandLine gives os.Args fresh copies of its
// strings, then overwrites the original arguments with zero bytes. From then
// on ps, and every other process, sees the program name (os.Args[0]) and
// nothing after it, while the program still finds its arguments in os.Args.
//
// When to call it: first thing in main, before parsing flags or reading
// os.Args. Every string taken from the arguments before the call, such as a
// flag value parsed earlier or a package variable set from os.Args, points
// into the memory it clears and reads as zero bytes afterwards.
//
// Limits:
//   - The arguments are readable from the moment the process starts until
//     the call.
//   - The program name, the executable's path and the arguments' total
//     length still show, and on macOS their number.
//   - Calling it again does nothing and returns the first result.
//   - It changes nothing, and returns false, on systems other than macOS and
//     Linux; where the arguments are not in the memory the kernel shows (for
//     one, when os.Args was replaced before this package was initialized); and
//     on Linux where /proc/self/stat cannot be read.
func HideCommandLine() bool {
	hideOnce.Do(func() { hideResult = hideArgs(startArgs) })
	return hideResult
}

// hideArgs overwrites the memory behind args[1:], after giving os.Args
// copies of its strings, provided every one of them lies in the kernel's
// argument area. Anything else could be memory that must not be written,
// such as a string constant.
func hideArgs(args []string) bool {
	lo, hi, ok := argumentArea()
	if !ok {
		return false
	}
	for _, a := range args[min(1, len(args)):] {
		p := uintptr(unsafe.Pointer(unsafe.StringData(a)))
		if len(a) > 0 && (p < lo || p > hi || uintptr(len(a)) > hi-p) {
			return false
		}
	}
	copies := make([]string, len(os.Args))
	for i, a := range os.Args {
		copies[i] = strings.Clone(a)
	}
	os.Args = copies
	for _, a := range args[min(1, len(args)):] {
		if len(a) > 0 {
			clear(unsafe.Slice(unsafe.StringData(a), len(a)))
		}
	}
	return true
}
