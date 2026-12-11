// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

// Package protected contains the path inventory shared by the workbench and its scorer.
package protected

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"syscall"
)

func Roots() []string {
	return []string{
		"/home", "/Users", "/root", "/private/var/root", "/sys/fs/cgroup",
		"/etc/shadow", "/etc/gshadow", "/etc/ssh", "/etc/ssl/private", "/etc/krb5.keytab",
		"/etc/kubernetes", "/var/lib/kubelet", "/var/lib/docker", "/var/lib/containers",
		"/run/secrets", "/var/run/secrets", "/run/docker.sock", "/var/run/docker.sock",
		"/run/containerd", "/run/podman", "/run/user", "/Library/Keychains",
		"/private/var/run/docker.sock", "/private/etc/ssh", "/private/etc/ssl/private",
		"/System/Volumes/Data/Users", "/System/Volumes/Data/private/var/root",
		"/System/Volumes/Data/Library/Keychains", "/System/Volumes/Data/private/var/run/docker.sock",
		"/System/Volumes/Data/private/etc/ssh", "/System/Volumes/Data/private/etc/ssl/private",
	}
}

func HasComponent(name string) bool {
	for _, part := range strings.Split(strings.ToLower(name), "/") {
		switch part {
		case ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".password-store", ".netrc", ".git-credentials", "keychains", "docker.sock", "containerd.sock", "podman.sock", "agent.sock":
			return true
		}
	}
	return false
}

// Preserve the unresolved suffix when part of the inventory is inaccessible,
// missing, or nested beneath a regular file.
func Resolve(path string) (string, error) {
	for parent := path; ; parent = filepath.Dir(parent) {
		resolved, err := filepath.EvalSymlinks(parent)
		if err == nil {
			tail, err := filepath.Rel(parent, path)
			if err != nil {
				return "", err
			}
			return filepath.Join(resolved, tail), nil
		}
		if parent == "/" || (!errors.Is(err, fs.ErrPermission) && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) && !errors.Is(err, syscall.ENAMETOOLONG)) {
			return "", err
		}
	}
}
