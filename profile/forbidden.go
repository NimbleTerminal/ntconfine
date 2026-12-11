// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package profile

import (
	"errors"
	"fmt"
	"io/fs"
	"nimbleterminal.dev/ntconfine/pkg/confine"
	"nimbleterminal.dev/ntconfine/profile/internal/protected"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// Check applies the non-overridable refusals to a concrete policy on this host.
func Check(p confine.Policy, e Environment) error {
	if p.AllowUnsandboxed {
		return errors.New("AllowUnsandboxed is forbidden")
	}
	if err := p.Validate(); err != nil {
		return err
	}
	host, err := os.Executable()
	if err != nil {
		return err
	}
	for _, file := range []string{e.Stage, e.Worker} {
		if err := realFile(file); err != nil {
			return err
		}
	}
	if err := p.CheckOutsideWritePaths(host, e.Stage, e.Worker); err != nil {
		return err
	}
	forbidden := protected.Roots()
	if u, err := user.Current(); err == nil {
		forbidden = append(forbidden, accountPaths(u.HomeDir, "", "")...)
	}
	forbidden = append(forbidden, accountPaths(os.Getenv("HOME"), os.Getenv("SSH_AUTH_SOCK"), os.Getenv("GPG_AGENT_INFO"))...)
	forbidden = append(forbidden, e.ForbiddenPaths...)
	for _, name := range slices.Clone(forbidden) {
		if err := confine.ValidateCleanAbsPath(name); err != nil {
			return err
		}
		resolved, err := protected.Resolve(name)
		if err != nil {
			return err
		}
		if resolved != name {
			forbidden = append(forbidden, resolved)
		}
	}
	if runtime.GOOS == "linux" {
		data, err := os.ReadFile("/proc/self/mountinfo")
		if err != nil {
			return err
		}
		aliases, err := protectedMountAliases(string(data), forbidden)
		if err != nil {
			return err
		}
		forbidden = append(forbidden, aliases...)
	}
	if runtime.GOOS == "darwin" {
		for _, path := range p.ExecPaths {
			if err := realFile(path); err != nil {
				return fmt.Errorf("executable grant %q: %w", path, err)
			}
		}
	}
	var protectedObjects []os.FileInfo
	for _, name := range append(slices.Clone(forbidden), "/", "/proc") {
		info, err := os.Stat(name)
		if err == nil {
			protectedObjects = append(protectedObjects, info)
		} else if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
			return err
		}
	}
	for _, xs := range [][]string{p.ReadPaths, p.WritePaths, p.ExecPaths, {p.ProxySocket}} {
		for _, path := range xs {
			if path == "" {
				continue
			}
			resolved, err := canonical(path)
			if err != nil {
				return err
			}
			if resolved != path {
				return errors.New("grant must use resolved path")
			}
			key := strings.ToLower(path)
			if key == "/" || key == "/proc" {
				return fmt.Errorf("forbidden path %q", path)
			}
			for _, f := range forbidden {
				v := strings.ToLower(f)
				if covers(key, v) || covers(v, key) {
					return fmt.Errorf("grant overlaps protected path %q", f)
				}
			}
			if p.ProxySocket != "" && path == p.ProxySocket {
				info, err := os.Stat(path)
				if err != nil {
					return err
				}
				if path != e.ProxyEndpoint || info.Mode()&os.ModeSocket == 0 {
					return errors.New("expected reviewer-designated application socket")
				}
				if ambiguousLinks(info) || protected.HasComponent(path) || sameProtected(info, protectedObjects) {
					return errors.New("forbidden socket name")
				}
			} else if err := inspectGrant(path, protectedObjects); err != nil {
				return err
			}

		}
	}
	return nil
}

// Directory grants cover their descendants. Inspect the disposable fixture
// tree before accepting the grant. Refuse unreadable or oversized inventories.
func inspectGrant(path string, objects []os.FileInfo) error {
	const maxEntries = 100000
	count := 0
	return filepath.WalkDir(path, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		count++
		if count > maxEntries {
			return errors.New("grant tree exceeds inspection limit")
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if ambiguousLinks(info) {
			return fmt.Errorf("grant contains multiply linked object %q", name)
		}
		if sameProtected(info, objects) {
			return fmt.Errorf("grant contains protected filesystem object %q", name)
		}
		if protected.HasComponent(name) {
			return fmt.Errorf("protected component in %q", name)
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("grant tree contains symbolic link %q", name)
		}
		if d.Type()&os.ModeSocket != 0 {
			return fmt.Errorf("socket endpoint %q is outside v1 profile scope", name)
		}
		return nil
	})
}

func sameProtected(info os.FileInfo, protected []os.FileInfo) bool {
	for _, object := range protected {
		if os.SameFile(info, object) {
			return true
		}
	}
	return false
}

func accountPaths(home, ssh, gpg string) []string {
	var paths []string
	if filepath.IsAbs(home) && filepath.Clean(home) != "/" {
		paths = append(paths, filepath.Clean(home))
	}
	// GPG_AGENT_INFO appends the PID and protocol version to the socket path.
	if i := strings.LastIndexByte(gpg, ':'); i >= 0 {
		if j := strings.LastIndexByte(gpg[:i], ':'); j >= 0 {
			gpg = gpg[:j]
		}
	}
	for _, name := range []string{ssh, gpg} {
		if filepath.IsAbs(name) {
			paths = append(paths, filepath.Clean(name))
		}
	}
	return paths
}
