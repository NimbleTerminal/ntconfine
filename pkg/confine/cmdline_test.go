// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package confine

import (
	"os"
	"strings"
	"testing"
)

// hideArgs writes nothing, and leaves os.Args alone, unless every argument
// lies in the memory the kernel shows as the command line: not a string
// constant, not a string on the heap, and not a real argument mixed with
// either.
func TestHideArgsWritesOnlyTheArgumentArea(t *testing.T) {
	if _, _, ok := argumentArea(); !ok {
		t.Skip("HideCommandLine does not know where this system keeps the command line")
	}
	saved := os.Args
	t.Cleanup(func() { os.Args = saved })
	heap := strings.Clone("heap-string")
	cases := [][]string{{"prog", "string-constant"}, {"prog", heap}}
	var real, realBefore string
	if len(startArgs) > 1 {
		real, realBefore = startArgs[1], strings.Clone(startArgs[1])
		cases = append(cases, []string{"prog", real, "string-constant"})
	}
	for _, args := range cases {
		if hideArgs(args) {
			t.Errorf("hideArgs(%q) = true, want false", args)
		}
	}
	if heap != "heap-string" {
		t.Errorf("hideArgs wrote to a heap string: %q", heap)
	}
	if real != realBefore {
		t.Errorf("hideArgs cleared a real argument alongside a constant: %q", real)
	}
	if &os.Args[0] != &saved[0] {
		t.Error("hideArgs replaced os.Args although it hid nothing")
	}
}
