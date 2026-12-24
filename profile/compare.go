// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

// Package profile renders and reviews confinement policies on the target machine.
package profile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"nimbleterminal.dev/ntconfine/pkg/confine"
)

type Relation string

const (
	Equal        Relation = "Equal"
	Tighter      Relation = "Tighter"
	Wider        Relation = "Wider"
	Incomparable Relation = "Incomparable"

	// Linux stage rlimit defaults (landlock_rights.go).
	defaultMaxOpenFiles    uint64 = 1024
	defaultMaxProcesses    uint64 = 4096
	defaultMaxAddressSpace uint64 = 16 << 30
)

func covers(parent, child string) bool {
	return parent == child || strings.HasPrefix(child, strings.TrimSuffix(parent, "/")+"/")
}

func canonical(s string) (string, error) {
	if err := confine.ValidateCleanAbsPath(s); err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(s)
}

func pathSet(xs []string) ([]string, error) {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		p, err := canonical(x)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func subset(a, b []string, contains func(string, string) bool) bool {
	for _, child := range a {
		found := false
		for _, parent := range b {
			if contains(parent, child) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Compare classifies candidate relative to baseline on this platform. An error
// means the relation could not be proved and must never authorize execution.
func Compare(baseline, candidate confine.Policy) (Relation, error) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return Incomparable, errors.New("unsupported platform")
	}
	var less, more bool
	order := func(a, b uint64) { less = less || b < a; more = more || b > a }
	flag := func(a, b bool) {
		if a != b {
			if b {
				more = true
			} else {
				less = true
			}
		}
	}
	literal := func(a, b string) bool { return a == b }
	for _, pair := range []struct {
		a, b                    []string
		literal, mountSensitive bool
	}{
		{baseline.ReadPaths, candidate.ReadPaths, false, false},
		{baseline.WritePaths, candidate.WritePaths, false, runtime.GOOS == "linux" && (baseline.AllowMetadata || candidate.AllowMetadata)},
		{baseline.ExecPaths, candidate.ExecPaths, runtime.GOOS == "darwin", false},
	} {
		a, err := pathSet(pair.a)
		if err != nil {
			return Incomparable, err
		}
		b, err := pathSet(pair.b)
		if err != nil {
			return Incomparable, err
		}
		contains := covers
		if pair.literal || pair.mountSensitive {
			contains = literal
		}
		ab, ba := subset(a, b, contains), subset(b, a, contains)
		// Metadata isolation creates mount boundaries at writable roots. Changing
		// those boundaries can change write and cross-directory rename authority.
		if pair.mountSensitive && len(a) > 0 && len(b) > 0 && (!ab || !ba || baseline.AllowMetadata != candidate.AllowMetadata) {
			return Incomparable, nil
		}
		if !ab {
			less = true
		}
		if !ba {
			more = true
		}
	}
	flag(baseline.AllowUnsandboxed, candidate.AllowUnsandboxed)
	flag(baseline.GPU, candidate.GPU)
	flag(baseline.Camera, candidate.Camera)
	flag(baseline.Speaker, candidate.Speaker)
	if runtime.GOOS == "linux" {
		flag(baseline.AllowTruncate || baseline.GPU, candidate.AllowTruncate || candidate.GPU)
		// The Linux stage filter denies connect(2) only when GPU is set without
		// a ProxySocket, so dropping GPU without a proxy removes that refusal.
		flag(!baseline.GPU || baseline.ProxySocket != "", !candidate.GPU || candidate.ProxySocket != "")
		flag(baseline.AllowSignals, candidate.AllowSignals)
		flag(baseline.AllowMetadata, candidate.AllowMetadata)
		for _, v := range [][3]uint64{
			{baseline.MaxOpenFiles, candidate.MaxOpenFiles, defaultMaxOpenFiles},
			{baseline.MaxProcesses, candidate.MaxProcesses, defaultMaxProcesses},
			{baseline.MaxAddressSpace, candidate.MaxAddressSpace, defaultMaxAddressSpace},
		} {
			a, b := v[0], v[1]
			if a == 0 {
				a = v[2]
			}
			if b == 0 {
				b = v[2]
			}
			order(a, b)
		}
	}
	// Distinct named proxy endpoints have no known privilege ordering.
	a, b := baseline.ProxySocket, candidate.ProxySocket
	for _, p := range []*string{&a, &b} {
		if *p != "" {
			v, err := canonical(*p)
			if err != nil {
				return Incomparable, err
			}
			*p = v
		}
	}
	if a != b {
		less = less || a != ""
		more = more || b != ""
	}
	switch {
	case less && more:
		return Incomparable, nil
	case less:
		return Tighter, nil
	case more:
		return Wider, nil
	default:
		return Equal, nil
	}
}

func realFile(path string) error {
	p, err := canonical(path)
	if err != nil {
		return err
	}
	if p != path {
		return errors.New("use a resolved path")
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("expected regular file")
	}
	return nil
}
