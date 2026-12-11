// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package profile

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Map both the configured tree and any filesystems mounted beneath it to
// their other visible names. Include covered mounts conservatively.
func protectedMountAliases(table string, protected []string) ([]string, error) {
	type mount struct{ point, root string }
	groups := map[string][]mount{}
	aliases := map[string]bool{}
	decode := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, "\\")
	for _, line := range strings.Split(strings.TrimSuffix(table, "\n"), "\n") {
		f := strings.SplitN(line, " ", 6)
		if len(f) != 6 || !strings.HasPrefix(f[4], "/") {
			return nil, fmt.Errorf("invalid mount inventory")
		}
		if !strings.HasPrefix(f[3], "/") {
			// Anonymous kernel objects have no directory subtree to project.
			// Keep the object itself out of grants without rejecting other paths.
			_, tail, ok := strings.Cut(f[5], " - ")
			kind, _, _ := strings.Cut(tail, " ")
			if !ok || f[3] == "" || (kind != "nsfs" && kind != "pipefs" && kind != "sockfs") {
				return nil, fmt.Errorf("invalid mount inventory")
			}
			aliases[decode.Replace(f[4])] = true
			continue
		}
		groups[f[2]] = append(groups[f[2]], mount{decode.Replace(f[4]), decode.Replace(f[3])})
	}
	// Project the intersection of tree and from under the other name to.
	project := func(tree, from, to string) (string, bool) {
		if covers(tree, from) {
			return to, true
		}
		if covers(from, tree) {
			return filepath.Join(to, strings.TrimPrefix(tree, from)), true
		}
		return "", false
	}
	for _, group := range groups {
		for _, src := range group {
			for _, tree := range protected {
				root, ok := project(tree, src.point, src.root)
				if !ok {
					continue
				}
				for _, dst := range group {
					if dst == src {
						continue
					}
					if path, ok := project(root, dst.root, dst.point); ok {
						aliases[path] = true
					}
				}
			}
		}
	}
	paths := make([]string, 0, len(aliases))
	for name := range aliases {
		paths = append(paths, name)
	}
	return paths, nil
}
