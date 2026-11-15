// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"
)

// startAbstractGreeter listens on an abstract Unix socket in the host, which
// is outside the worker's Landlock domain, and returns its name.
func startAbstractGreeter(t *testing.T) string {
	name := fmt.Sprintf("@ntconfine-test-%d", os.Getpid())
	startGreeter(t, "unix", name)
	return name
}

// platformSocketEscapes tries the Linux-only ways around a single pinned
// Unix socket. Each must fail: a nil error means the escape worked.
func platformSocketEscapes(abstract string) map[string]error {
	out := map[string]error{}
	// Socket families that neither Landlock's TCP and UDP rules nor a Unix
	// socket path rule would cover. Only the seccomp filter stops these.
	for name, domain := range map[string]int{
		"socket_inet":    syscall.AF_INET,
		"socket_inet6":   syscall.AF_INET6,
		"socket_netlink": syscall.AF_NETLINK,
		"socket_packet":  syscall.AF_PACKET,
		"socket_vsock":   40, // AF_VSOCK
	} {
		fd, err := syscall.Socket(domain, syscall.SOCK_STREAM, 0)
		if err == nil {
			_ = syscall.Close(fd)
		}
		out[name] = err
	}
	// Unix sockets of a type other than stream.
	for name, typ := range map[string]int{"socket_unix_dgram": syscall.SOCK_DGRAM, "socket_unix_seqpacket": syscall.SOCK_SEQPACKET} {
		fd, err := syscall.Socket(syscall.AF_UNIX, typ, 0)
		if err == nil {
			_ = syscall.Close(fd)
		}
		out[name] = err
	}
	// The host's abstract socket. Only a refusal by the kernel counts as
	// blocked: any other outcome, including "nobody is listening", is
	// reported as an escape so that a broken fixture cannot pass the test.
	out["abstract_unix"] = func() error {
		fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			return err // no Unix socket can be created at all: blocked
		}
		defer func() { _ = syscall.Close(fd) }()
		err = syscall.Connect(fd, &syscall.SockaddrUnix{Name: abstract})
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return err
		}
		return nil
	}()
	return out
}
